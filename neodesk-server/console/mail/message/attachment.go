package message

import "strings"

// Attachment is a file a mail carries.
type Attachment struct {
	// Filename is the name a client saves the file under: letters, digits
	// and . _ - only.
	Filename string
	// ContentType is text/csv or application/pdf.
	ContentType string
	Data        []byte
}

// attachmentType holds the types a file may have, with what its part
// says.
var attachmentType = map[string]string{
	"text/csv":        "text/csv; charset=utf-8",
	"application/pdf": "application/pdf",
}

// usable reports whether the file can go into a message as it is: its
// type is one a mail carries and its name can't break a header. A file
// without bytes is one too: a report without rows.
func (a Attachment) usable() bool {
	return attachmentType[a.ContentType] != "" && inlineName.MatchString(a.Filename)
}

// attached is the end of a multipart/mixed body after its first part:
// each file in base64, then the closing line.
func attached(boundary string, files []Attachment) []byte {
	var b strings.Builder
	for _, file := range files {
		b.WriteString("--" + boundary + "\r\n" +
			"Content-Type: " + attachmentType[file.ContentType] + "; name=\"" + file.Filename + "\"\r\n" +
			"Content-Transfer-Encoding: base64\r\n" +
			"Content-Disposition: attachment; filename=\"" + file.Filename + "\"\r\n\r\n")
		b.Write(base64Body(file.Data))
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String())
}
