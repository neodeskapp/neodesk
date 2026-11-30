package users

import "net/http"

// SetBeforeErase sets the hook that runs after the checks of an erasure
// and before the erasure itself; nil removes it.
func SetBeforeErase(fn func(*http.Request)) { beforeErase = fn }
