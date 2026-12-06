//go:build wazuhtesthooks

package wazuh

import "github.com/neodeskapp/neodesk/neodesk-server/console/wazuh/pack"

// SetPackSource replaces how the installer builds the pack for a base,
// and the pack files the API role names, for live tests that need a
// broken pack or one with lists; nil goes back to the shipped pack. Only
// in builds with the tag wazuhtesthooks: a server never has it.
func (s *Service) SetPackSource(fn func(base int) (*pack.Pack, error)) {
	s.setPackSource(fn)
	if fn == nil {
		rolePackHook = nil
		return
	}
	rolePackHook = func() map[FileKind][]string {
		p, err := fn(pack.DefaultBase)
		if err != nil {
			return packFileNames()
		}
		out := map[FileKind][]string{}
		for _, f := range p.Files {
			if k, ok := fileKindOfDir(f.Dir); ok {
				out[k] = append(out[k], f.Name)
			}
		}
		return out
	}
}
