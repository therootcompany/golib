// Package csvdb provides a generic CSV/TSV database adapter.
// Store implements both rowsync.Fetcher and rowsync.Updater over a file
// in an os.Root directory, with optional normalization.
package csvdb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/therootcompany/golib/database/csvx"
	"github.com/therootcompany/golib/database/rowsync"

	"github.com/jszwec/csvutil"
)

// ErrHeaderMismatch signals that the existing file's header doesn't
// match the encoder's header. Append paths return it — schema drift
// is a migration, an explicit rewrite (Vacuum or WriteAll), never
// incompatible rows appended.
var ErrHeaderMismatch = errors.New("csvdb: existing file header does not match encoded header")

// Combined fetches from several stores and concatenates their rows, e.g.
// clients.tsv + redirects.tsv, which share one row type and one target.
type Combined[T any] struct {
	Stores []rowsync.Fetcher[T]
}

func (c *Combined[T]) Init(_ context.Context) ([]rowsync.Message, error) {
	if c == nil || len(c.Stores) == 0 {
		return nil, errors.New("at least one store is required")
	}
	var messages []rowsync.Message
	for _, s := range c.Stores {
		msgs, err := s.Init(context.Background())
		if err != nil {
			return nil, err
		}
		messages = append(messages, msgs...)
	}
	return messages, nil
}

func (c *Combined[T]) Fetch(ctx context.Context) ([]T, error) {
	if c == nil || len(c.Stores) == 0 {
		return nil, errors.New("at least one store is required")
	}
	var rows []T
	for _, s := range c.Stores {
		part, err := s.Fetch(ctx)
		if err != nil {
			return nil, err
		}
		rows = append(rows, part...)
	}
	return rows, nil
}

func fetchRows[T any](root *os.Root, name, format string) ([]T, error) {
	info, err := root.Stat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Size() == 0 {
		return nil, nil
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return parseFile[T](file, format)
}

func appendRows[T any](root *os.Root, name, format string, items []T) error {
	if len(items) == 0 {
		return nil
	}
	var encoded bytes.Buffer
	if err := writeFile(&encoded, items, format); err != nil {
		return err
	}
	data := encoded.Bytes()
	encodedHeader := data
	if i := bytes.IndexByte(data, '\n'); i >= 0 {
		encodedHeader = data[:i]
	}
	if info, err := root.Stat(name); err == nil && info.Size() > 0 {
		existing, err := root.Open(name)
		if err != nil {
			return err
		}
		scanner := bufio.NewScanner(existing)
		var existingHeader []byte
		if scanner.Scan() {
			existingHeader = scanner.Bytes()
		}
		_ = existing.Close()
		if !bytes.Equal(existingHeader, encodedHeader) {
			return ErrHeaderMismatch
		}
		newline := bytes.IndexByte(data, '\n')
		if newline < 0 || newline+1 >= len(data) {
			return errors.New("append TSV: encoded rows have no data record")
		}
		data = data[newline+1:]
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	writer := bufio.NewWriter(file)
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Flush()
}

func replaceRows[T any](root *os.Root, name, format string, items []T) error {
	return AtomicWrite(root, name, func(tmp *os.File) error {
		return writeFile[T](tmp, items, format)
	})
}

func resolveFormat(name, format string) string {
	if strings.TrimSpace(format) != "" {
		return strings.ToLower(strings.TrimSpace(format))
	}
	return detectFormat(name)
}

func detectFormat(name string) string {
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".tsv", ".tab":
		return "tsv"
	default:
		return "csv"
	}
}

func parseFile[T any](r io.Reader, format string) ([]T, error) {
	reader := csv.NewReader(r)
	reader.Comment = '#'
	if format == "tsv" {
		reader.Comma = '\t'
	}
	reader.FieldsPerRecord = -1
	dec, err := csvutil.NewDecoder(reader)
	if err != nil {
		return nil, err
	}
	dec.Tag = "json"
	dec.WithUnmarshalers(csvx.Unmarshalers())
	var items []T
	for {
		var item T
		if err := dec.Decode(&item); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func writeFile[T any](w io.Writer, items []T, format string) error {
	cw := csv.NewWriter(w)
	if format == "tsv" {
		cw.Comma = '\t'
	}
	enc := csvutil.NewEncoder(cw)
	enc.Tag = "json"
	enc.WithMarshalers(csvx.Marshalers())
	if err := enc.Encode(items); err != nil {
		return err
	}
	cw.Flush()
	return cw.Error()
}
