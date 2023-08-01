package ipqs_middleware

import "errors"

var (
	ErrKeyIsMissed = errors.New("this key is not found in storage")
	ErrKeyNotSet   = errors.New("this key is not set in storage")
)
