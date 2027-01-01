package resolve

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sage-x-project/sage/adapters/registry/ethereum"

	"github.com/sage-x-project/sage-gateway/internal/private"
)

const maxNetworkFileBytes = 64 << 10

// networkFile is the network file of sage-did.
type networkFile struct {
	ChainID           uint64   `json:"chainId"`
	Registry          string   `json:"registry"`
	Endpoints         []string `json:"endpoints"`
	SingleTrustedNode bool     `json:"singleTrustedNode"`
	Confirmations     uint64   `json:"confirmations"`
	MaxBlockAge       string   `json:"maxBlockAge"`
}

// LoadNetwork reads the JSON file that names the chain, the registry and the
// nodes. It is the one that sage-did takes. NewDID checks the values and refuses
// a file that leaves one of the three out.
//
// The URL of a node often holds an access key, so no other user may read the
// file, and no error quotes it.
func LoadNetwork(path string) (ethereum.Config, error) {
	f, err := private.Open(path)
	if err != nil {
		return ethereum.Config{}, fmt.Errorf("network file: %w", err)
	}
	defer func() { _ = f.Close() }()
	d := json.NewDecoder(io.LimitReader(f, maxNetworkFileBytes))
	d.DisallowUnknownFields() // a misspelled member would get its default
	var n networkFile
	if err := d.Decode(&n); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field") { // the text of this one quotes the name
			err = errors.New("a member is not one of chainId, registry, endpoints, singleTrustedNode, confirmations and maxBlockAge")
		}
		return ethereum.Config{}, fmt.Errorf("network file %s: %w", path, err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return ethereum.Config{}, fmt.Errorf("network file %s: more than one JSON value", path)
	}
	c := ethereum.DefaultConfig(n.ChainID, n.Registry, n.Endpoints...)
	c.SingleTrustedNode, c.Confirmations = n.SingleTrustedNode, n.Confirmations
	if n.MaxBlockAge != "" {
		if c.MaxBlockAge, err = time.ParseDuration(n.MaxBlockAge); err != nil {
			return ethereum.Config{}, fmt.Errorf("network file %s: maxBlockAge is not a duration such as \"30m\"", path)
		}
	}
	return c, nil
}
