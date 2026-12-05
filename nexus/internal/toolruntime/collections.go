package toolruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const MaxCollectionArchive = 8 << 20
const collectionRoute = "/v1/ansible/collections"

var ErrCollectionCapacity = errors.New("managed Ansible collection cache is full")

func (c *Client) AddCollection(ctx context.Context, data []byte) (string, error) {
	if len(data) < 10 || len(data) > MaxCollectionArchive {
		return "", ErrInput
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://nexus-runtime"+collectionRoute, bytes.NewReader(data))
	if err != nil {
		return "", ErrInput
	}
	request.Header.Set("Content-Type", "application/gzip")
	request.GetBody = nil
	response, err := c.http.Do(request)
	if err != nil {
		return "", ErrUncertain
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusBadRequest:
		return "", ErrInput
	case http.StatusInsufficientStorage:
		return "", ErrCollectionCapacity
	case http.StatusCreated:
		var result struct{ SHA256 string }
		body, err := io.ReadAll(io.LimitReader(response.Body, 257))
		if err == nil && len(body) <= 256 && decodeFields(body, &result, map[string]bool{"sha256": true}) == nil && digest(result.SHA256) {
			return result.SHA256, nil
		}
	}
	return "", ErrUncertain
}

func writeCollection(w http.ResponseWriter, checksum string) {
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"sha256": checksum})
}
