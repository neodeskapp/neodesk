package pack

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/catalogue"
)

// Sequence is a test of a correlation rule as the sequences file writes
// it: events sent in order through one logtest session of their own,
// each with the rule it must raise.
type Sequence struct {
	Name string `json:"name"`
	// Rule is the correlation rule's offset.
	Rule int `json:"rule"`
	// Fires says whether the last step raises the rule.
	Fires bool `json:"fires"`
	// Lists, when set, are the list files the sequence needs, by name,
	// each with exactly these lines; a list with no lines must be empty.
	// The install's check can't set lists on a site's manager and skips
	// such sequences; contrib/wazuh/check.sh sets them.
	Lists map[string][]string `json:"lists,omitempty"`
	Steps []SequenceStep      `json:"steps"`
}

// SequenceStep is one event and what it must raise. The expectation is
// a vector's (offset, level, groups, compliance, MITRE).
type SequenceStep struct {
	Vector
	// Clocks are conditions of the manager's clock, tried in order; the
	// first that holds names the rule instead of the step's own.
	Clocks []ClockCase `json:"clocks,omitempty"`
}

// ClockCase is a condition of the manager's clock ("time !07:00 - 19:00",
// "weekday weekends") and the rule that holds under it.
type ClockCase struct {
	Clock string `json:"clock"`
	Vector
}

// buildSequences makes the sequences of the active correlation rules,
// each step with the full expectation of its rule.
func buildSequences(rules []rule) ([]Sequence, error) {
	byOffset := map[int]rule{}
	for _, r := range rules {
		byOffset[r.offset] = r
	}
	at := func(offset int) (rule, error) {
		r, ok := byOffset[offset]
		if !ok {
			return rule{}, fmt.Errorf("sequences: no rule at offset %d", offset)
		}
		return r, nil
	}
	var out []Sequence
	for _, c := range catalogue.Correlations() {
		if !c.Active() {
			continue
		}
		if _, err := at(c.Offset); err != nil {
			return nil, err
		}
		for _, s := range c.Sequences {
			seq := Sequence{Name: c.Key + ": " + s.Name, Rule: c.Offset, Fires: s.Fires, Lists: s.Lists}
			for i, st := range s.Steps {
				r, err := at(st.Offset)
				if err != nil {
					return nil, err
				}
				step := SequenceStep{Vector: expect(Vector{Name: fmt.Sprintf("step %d", i+1), Case: "sequence", Event: string(st.Event)}, r)}
				for _, cc := range st.Clocks {
					cr, err := at(cc.Offset)
					if err != nil {
						return nil, err
					}
					if !strings.HasPrefix(cc.Clock, "time ") && !strings.HasPrefix(cc.Clock, "weekday ") {
						return nil, fmt.Errorf("sequences: %s: clock %q", seq.Name, cc.Clock)
					}
					step.Clocks = append(step.Clocks, ClockCase{Clock: cc.Clock, Vector: expect(Vector{Name: step.Name, Case: "sequence"}, cr)})
				}
				seq.Steps = append(seq.Steps, step)
			}
			out = append(out, seq)
		}
	}
	return out, nil
}

// sequencesJSONL writes one sequence per line.
func sequencesJSONL(sequences []Sequence) ([]byte, error) {
	var b bytes.Buffer
	for _, s := range sequences {
		line, err := marshal(s)
		if err != nil {
			return nil, err
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}
