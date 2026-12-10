package branding

// The vectors were recorded from the Node console, which named the
// settings in camelCase. They are read with the names of 4.0.0
// (withNewNames); a text the vectors hold only as a hash is compared with
// the old names put back (withNodeNames).

var newNames, nodeNames = namesTable(false), namesTable(true)

func namesTable(back bool) map[string]string {
	out := map[string]string{}
	for old, name := range renamedKeys {
		if back {
			out[name] = old
		} else {
			out[old] = name
		}
	}
	return out
}

// renameWords replaces every whole word of text (a run of letters,
// digits, "_" and "$") that names holds.
func renameWords(text string, names map[string]string) string {
	word := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
	}
	var out []byte
	last := 0
	for i := 0; i < len(text); {
		if !word(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && word(text[j]) {
			j++
		}
		if to, ok := names[text[i:j]]; ok {
			out = append(out, text[last:i]...)
			out = append(out, to...)
			last = j
		}
		i = j
	}
	if out == nil {
		return text
	}
	return string(append(out, text[last:]...))
}

// withNewNames is a recorded text with the names of 4.0.0.
func withNewNames(text string) string { return renameWords(text, newNames) }

// withNodeNames is what Go answered with the names the Node console used.
func withNodeNames(text string) string { return renameWords(text, nodeNames) }
