// Package pdftest reads back the documents package pdfdoc writes, for
// tests.
package pdftest

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"unicode/utf16"
)

var (
	streams    = regexp.MustCompile(`(?s)/FlateDecode /Length (\d+) >>\nstream\n`)
	actualText = regexp.MustCompile(`/ActualText <FEFF([0-9A-F]*)>`)
)

// Content is every stream of the document, unpacked, one after the other.
func Content(pdf []byte) (string, error) {
	var out bytes.Buffer
	for _, m := range streams.FindAllSubmatchIndex(pdf, -1) {
		n, _ := strconv.Atoi(string(pdf[m[2]:m[3]]))
		if m[1]+n > len(pdf) {
			return "", fmt.Errorf("a stream of %d bytes runs past the end", n)
		}
		zr, err := zlib.NewReader(bytes.NewReader(pdf[m[1] : m[1]+n]))
		if err != nil {
			return "", err
		}
		data, err := io.ReadAll(zr)
		if err != nil {
			return "", err
		}
		out.Write(data)
	}
	return out.String(), nil
}

// Texts are the lines of text the document shows, each in reading order
// (the ActualText pdfdoc gives every line).
func Texts(pdf []byte) ([]string, error) {
	content, err := Content(pdf)
	if err != nil {
		return nil, err
	}
	var texts []string
	for _, m := range actualText.FindAllStringSubmatch(content, -1) {
		raw, err := hex.DecodeString(m[1])
		if err != nil {
			return nil, err
		}
		units := make([]uint16, len(raw)/2)
		for i := range units {
			units[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		}
		texts = append(texts, string(utf16.Decode(units)))
	}
	return texts, nil
}
