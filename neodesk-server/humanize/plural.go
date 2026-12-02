package humanize

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// pluralRules are a language's CLDR cardinal rules, in the order zero,
// one, two, few, many; a number no rule matches is "other".
type pluralRules []pluralRule

type pluralRule struct {
	category string
	or       [][]relation // or of ands
}

type relation struct {
	operand byte
	mod     int // 0 for none
	negate  bool
	ranges  [][2]int
}

var pluralOrder = []string{"zero", "one", "two", "few", "many"}

func parsePluralRules(rules map[string]string) (pluralRules, error) {
	var out pluralRules
	for _, cat := range pluralOrder {
		text, ok := rules[cat]
		if !ok {
			continue
		}
		rule := pluralRule{category: cat}
		for _, and := range strings.Split(text, " or ") {
			var rels []relation
			for _, rel := range strings.Split(and, " and ") {
				r, err := parseRelation(strings.TrimSpace(rel))
				if err != nil {
					return nil, fmt.Errorf("%s: %w", cat, err)
				}
				rels = append(rels, r)
			}
			rule.or = append(rule.or, rels)
		}
		out = append(out, rule)
	}
	return out, nil
}

// parseRelation reads "i % 10 = 2..4,6" or "n != 1".
func parseRelation(s string) (relation, error) {
	var r relation
	left, right, ok := strings.Cut(s, "!=")
	if ok {
		r.negate = true
	} else if left, right, ok = strings.Cut(s, "="); !ok {
		return r, fmt.Errorf("relation %q", s)
	}
	expr := strings.Fields(left)
	if len(expr) == 0 || len(expr[0]) != 1 || !strings.Contains("nivwftce", expr[0]) {
		return r, fmt.Errorf("operand in %q", s)
	}
	r.operand = expr[0][0]
	if len(expr) == 3 && expr[1] == "%" {
		m, err := strconv.Atoi(expr[2])
		if err != nil {
			return r, fmt.Errorf("modulus in %q", s)
		}
		r.mod = m
	} else if len(expr) != 1 {
		return r, fmt.Errorf("expression in %q", s)
	}
	for _, item := range strings.Split(strings.TrimSpace(right), ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(item), "..")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return r, fmt.Errorf("value in %q", s)
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				return r, fmt.Errorf("value in %q", s)
			}
		}
		r.ranges = append(r.ranges, [2]int{a, b})
	}
	return r, nil
}

// operands are a formatted number's CLDR plural operands.
type operands struct {
	n          float64
	i, v, w    int
	f, t, c, e int
}

// operandsOf reads the operands from the digits a number is shown with
// ("1.50" has v = 2), as ICU does.
func operandsOf(intPart, frac string) operands {
	var o operands
	o.n, _ = strconv.ParseFloat(intPart+"."+frac+"0", 64)
	o.i, _ = strconv.Atoi(trimToInt(intPart))
	o.v = len(frac)
	o.f, _ = strconv.Atoi(trimToInt(frac))
	t := strings.TrimRight(frac, "0")
	o.w = len(t)
	o.t, _ = strconv.Atoi(trimToInt(t))
	return o
}

// trimToInt keeps the last 9 digits so huge values still parse; plural
// rules only look at the low digits.
func trimToInt(s string) string {
	if s == "" {
		return "0"
	}
	if len(s) > 9 {
		return s[len(s)-9:]
	}
	return s
}

func (o operands) value(op byte) float64 {
	switch op {
	case 'n':
		return o.n
	case 'i':
		return float64(o.i)
	case 'v':
		return float64(o.v)
	case 'w':
		return float64(o.w)
	case 'f':
		return float64(o.f)
	case 't':
		return float64(o.t)
	case 'c', 'e':
		return float64(o.e)
	}
	return 0
}

func (r relation) holds(o operands) bool {
	x := o.value(r.operand)
	if r.mod != 0 {
		x = math.Mod(x, float64(r.mod))
	}
	in := false
	if x == math.Trunc(x) {
		for _, rg := range r.ranges {
			if x >= float64(rg[0]) && x <= float64(rg[1]) {
				in = true
				break
			}
		}
	}
	return in != r.negate
}

// category is the plural category of a number shown as intPart.frac.
func (p pluralRules) category(intPart, frac string) string {
	o := operandsOf(intPart, frac)
	for _, rule := range p {
		for _, and := range rule.or {
			ok := true
			for _, rel := range and {
				if !rel.holds(o) {
					ok = false
					break
				}
			}
			if ok {
				return rule.category
			}
		}
	}
	return "other"
}
