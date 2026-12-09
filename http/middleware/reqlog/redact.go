// Copyright 2026 AJ ONeal <aj@therootcompany.com> (https://therootcompany.com)
//
// To the extent possible under law, the author(s) has dedicated all copyright
// and related and neighboring rights to this software to the public domain
// worldwide. This software is distributed without any warranty.
//
// SPDX-License-Identifier: CC0-1.0

package reqlog

import (
	"net/url"
	"strings"
)

// redact.go is the logging policy expressed as data, not a fork of the logger.
//
// One map of rules: name -> Masker. The "*" key is the fallback for every name
// the map does not list. With no "*" entry the fallback masks everything, which
// is the whitelist: nothing is logged in full unless you name it. Put
// "*": Allow in the map and it becomes a blacklist - everything is logged
// except the names you list.

// Masker turns a raw value into the string that goes in the log record. A nil
// Masker - and a missing rule - masks the whole value with '*'. Any function
// works: keep the domain of an email, truncate a name, replace a value with a
// fixed placeholder.
type Masker func(value string) string

// Allow is the identity Masker: log the value as it is. Use it as the "*"
// fallback to turn the whitelist into a blacklist.
func Allow(value string) string {
	return value
}

// MaskAll replaces every character with '*'. It is what nil means.
func MaskAll(value string) string {
	return strings.Repeat("*", len([]rune(value)))
}

// Keep keeps the first prefix and the last suffix characters of the value and
// masks everything in between with '*'. Masking counts runes, so an accented
// character is one character.
//
// The edge cases, all of them:
//
//   - a negative prefix or suffix is treated as 0;
//
//   - Keep(0, 0) masks the whole value, exactly like nil;
//
//   - a rule that covers the whole value (prefix+suffix >= len) masks the
//     whole value - a keep that keeps everything hides nothing, so a
//     four-character value under Keep(0, 4) is not unmasked, it is gone;
//
//   - there is no minimum mask length. The mask is simply the part of the
//     value that is not kept, so a short value gets a thin mask: Keep(0, 4)
//     on "hello" is "*ello". If a policy needs a floor - never mask fewer
//     than eight characters, say - supply the Masker that says so:
//
//     func(v string) string {
//     if len([]rune(v)) < 12 {
//     return reqlog.MaskAll(v)
//     }
//     return reqlog.Keep(0, 4)(v)
//     }
//
// Which end to keep is a data question, not a style one: a ULID is ordered by
// time, so its head is the useful half; an opaque token is random, so its tail
// is the half that tells two events apart.
func Keep(prefix, suffix int) Masker {
	return func(value string) string {
		runes := []rune(value)
		n := len(runes)

		if prefix < 0 {
			prefix = 0
		}
		if suffix < 0 {
			suffix = 0
		}
		if prefix+suffix == 0 || prefix+suffix >= n {
			return MaskAll(value)
		}
		return string(runes[:prefix]) + strings.Repeat("*", n-prefix-suffix) + string(runes[n-suffix:])
	}
}

// Redaction is the per-service logging policy.
type Redaction struct {
	// Query is the rule set for query parameters, looked up by name. The "*"
	// key is the fallback for every name not listed; no "*" key means the
	// whitelist default - mask everything.
	Query map[string]Masker

	// Path is the path policy: one function that gets the whole path and
	// returns what goes in the record. nil logs the path as it is - a path is
	// the request's identity, so it is not whitelisted the way query
	// parameters are. Write your own function, or build one with MaskPaths.
	Path Masker
}

// sanitizeQuery applies the rule to every value, preserving the order and
// encoding of the rest, so the query still reads like the request.
func sanitizeQuery(rawQuery string, red Redaction) string {
	if rawQuery == "" {
		return rawQuery
	}

	pairs := strings.Split(rawQuery, "&")
	for i, pair := range pairs {
		name, value, hasValue := strings.Cut(pair, "=")
		if !hasValue || value == "" {
			continue
		}
		key, err := url.QueryUnescape(name)
		if err != nil {
			key = name
		}
		pairs[i] = name + "=" + maskerFor(key, red.Query)(value)
	}
	return strings.Join(pairs, "&")
}

// maskerFor returns the rule for a name, or the "*" fallback, or MaskAll.
func maskerFor(name string, rules map[string]Masker) Masker {
	masker, ok := rules[name]
	if !ok {
		masker = rules["*"]
	}
	if masker == nil {
		return MaskAll
	}
	return masker
}

// redactedPath applies the path policy. No policy means the path is logged as
// it is.
func redactedPath(path string, red Redaction) string {
	if red.Path == nil {
		return path
	}
	return red.Path(path)
}

// MaskPaths builds a path Masker from patterns: a segment is a literal that
// must match, or a wildcard - "*" or "{name}" - matching exactly one path
// segment, e.g. "/rooms/*" or "/auth/{email}". The segment the wildcard
// matches is masked with segmentMasker (nil means MaskAll); segmentMasker is
// usually Keep(prefix, suffix).
//
// This is a convenience, not a requirement. Path redaction is a function you
// supply, so a service whose secrets live somewhere else writes its own:
//
//	Path: func(path string) string {
//		if strings.HasPrefix(path, "/invite/") {
//			return reqlog.MaskAll(path)
//		}
//		return path
//	}
func MaskPaths(segmentMasker Masker, patterns ...string) Masker {
	if segmentMasker == nil {
		segmentMasker = MaskAll
	}
	return func(path string) string {
		segments := strings.Split(path, "/")
		for _, pattern := range patterns {
			segs := strings.Split(strings.Trim(pattern, "/"), "/")
			if len(segs) == 0 {
				continue
			}
			for start := 0; start+len(segs) <= len(segments); start++ {
				if !matchSegments(segments, start, segs) {
					continue
				}
				for j, seg := range segs {
					if isWildcard(seg) {
						segments[start+j] = segmentMasker(segments[start+j])
					}
				}
			}
		}
		return strings.Join(segments, "/")
	}
}

// matchSegments reports whether pattern aligns with segments at start.
func matchSegments(segments []string, start int, pattern []string) bool {
	for j, want := range pattern {
		got := segments[start+j]
		if isWildcard(want) {
			if got == "" {
				return false
			}
			continue
		}
		if got != want {
			return false
		}
	}
	return true
}

// isWildcard reports whether a pattern segment matches any single path
// segment: "*" or "{name}".
func isWildcard(seg string) bool {
	return seg == "*" || (len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}')
}
