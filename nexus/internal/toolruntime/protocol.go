// Package toolruntime defines the private, installation-local shared-tool boundary.
// The API is a client of this protocol, never a Docker API client.
package toolruntime

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const Protocol = 1
const maxRequest = 1024
const maxResponse = 4096

var (
	ErrInput       = errors.New("invalid shared-tool request")
	ErrUnavailable = errors.New("shared-tool runtime unavailable")
	ErrUncertain   = errors.New("shared-tool operation unconfirmed; inspect before retrying")
	operationID    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	versionText    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
)

type Request struct {
	Protocol    int    `json:"protocol"`
	Tool        string `json:"tool"`
	Action      string `json:"action"`
	OperationID string `json:"operationId"`
	Revision    uint64 `json:"revision"`
}

func (r Request) valid() bool {
	if r.Protocol != Protocol || (r.Tool != "ansible" && r.Tool != "vault") {
		return false
	}
	switch r.Action {
	case "inspect":
		return r.OperationID == "" && r.Revision == 0
	case "enable", "disable":
		return operationID.MatchString(r.OperationID) && r.Revision > 0 && r.Revision < 1<<53
	default:
		return false
	}
}

type Status struct {
	Revision  uint64 `json:"revision"`
	Requested bool   `json:"requested"`
	State     string `json:"state"`
	Version   string `json:"version"`
	Reason    string `json:"reason"`
}

func (s Status) valid() bool {
	switch s.State {
	case "disabled", "preparing", "ready", "degraded", "stopping":
	default:
		return false
	}
	switch s.Reason {
	case "", "unavailable", "ownership_conflict", "operation_uncertain", "capacity", "unsupported", "health_check", "sealed", "uninitialized", "controller_pending":
	default:
		return false
	}
	if s.Version != "" && !versionText.MatchString(s.Version) {
		return false
	}
	switch s.State {
	case "ready":
		return s.Requested && s.Version != "" && s.Reason == ""
	case "preparing":
		return s.Requested
	case "stopping":
		return !s.Requested
	case "disabled":
		return !s.Requested && s.Reason == ""
	case "degraded":
		return s.Reason != ""
	}
	return false
}

type response struct {
	Protocol    int     `json:"protocol"`
	OperationID string  `json:"operationId"`
	Status      *Status `json:"status,omitempty"`
	Error       string  `json:"error,omitempty"`
}

var fields = map[string]bool{
	"protocol": true, "tool": true, "action": true, "operationId": true,
	"status": true, "error": true, "requested": true, "state": true,
	"version": true, "reason": true,
	"revision": true,
}

// Keep both directions strict, including duplicate fields and trailing values.
// This protocol has small objects of scalars; it accepts neither arrays nor
// deeply nested data, executable commands, paths, image references or URLs.
func decode(data []byte, target any) error {
	return decodeFields(data, target, fields)
}

func decodeFields(data []byte, target any, names map[string]bool) error {
	scanner := json.NewDecoder(bytes.NewReader(data))
	var value func(int) error
	value = func(depth int) error {
		if depth > 3 {
			return ErrInput
		}
		token, err := scanner.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			if delimiter != '{' {
				return ErrInput
			}
			seen := map[string]bool{}
			for scanner.More() {
				key, err := scanner.Token()
				name, ok := key.(string)
				if err != nil || !ok || !names[name] || seen[name] {
					return ErrInput
				}
				seen[name] = true
				if err := value(depth + 1); err != nil {
					return err
				}
			}
			end, err := scanner.Token()
			if err != nil || end != json.Delim('}') {
				return ErrInput
			}
		}
		return nil
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := scanner.Token(); err != io.EOF {
		return ErrInput
	}
	reader := json.NewDecoder(bytes.NewReader(data))
	reader.DisallowUnknownFields()
	return reader.Decode(target)
}
