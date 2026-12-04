package toolruntime

import (
	"context"
	"errors"
	"net/http"
	"net/url"
)

type networkRecord struct {
	Invocation string `json:"invocation"`
	ID         string `json:"id"`
}

type networkState struct {
	ID, Name, Driver, Scope string
	Internal, Ingress       bool
	Labels                  map[string]string
	Containers              map[string]any
}

func (r *DockerRuntime) ansibleNetwork(ctx context.Context, reconcile bool) error {
	if !reconcile && r.tools.Network.ID == "" {
		return ErrUncertain
	}
	create := false
	if r.tools.Network.Invocation == "" {
		invocation, err := randomIdentity()
		if err != nil {
			return err
		}
		r.tools.Network.Invocation = invocation
		if err := r.store.write("tools.json", r.tools); err != nil {
			r.tools.Network.Invocation = ""
			return err
		}
		create = true
	}
	if !operationID.MatchString(r.tools.Network.Invocation) || (r.tools.Network.ID != "" && !digest(r.tools.Network.ID)) {
		return ErrUnavailable
	}
	name := "nexus-" + r.cfg.ID + "-ansible-" + r.tools.Network.Invocation
	identity := r.tools.Network.ID
	if identity == "" {
		identity = name
	}
	var state networkState
	err := r.engine.read(ctx, "/v"+r.engine.api+"/networks/"+url.PathEscape(identity), &state)
	if errors.Is(err, errMissing) && create {
		labels := r.cfg.labels("ansible-network")
		labels["io.nexus.invocation"] = r.tools.Network.Invocation
		var result struct {
			ID string `json:"Id"`
		}
		if err := r.engine.mutate(ctx, http.MethodPost, "/networks/create", map[string]any{"Name": name, "Driver": "bridge", "CheckDuplicate": true, "Internal": false, "Ingress": false, "Attachable": false, "Labels": labels}, &result, 201); err != nil {
			return err
		}
		if !digest(result.ID) {
			return ErrUncertain
		}
		err = r.engine.read(ctx, "/v"+r.engine.api+"/networks/"+result.ID, &state)
	}
	if err != nil {
		return ErrUncertain
	}
	if !digest(state.ID) || state.Name != name || state.Driver != "bridge" || state.Scope != "local" || state.Internal || state.Ingress || !r.cfg.owns(state.Labels, "ansible-network") || state.Labels["io.nexus.invocation"] != r.tools.Network.Invocation || (r.tools.Network.ID != "" && state.ID != r.tools.Network.ID) {
		return errOwnership
	}
	if r.tools.Network.ID == "" {
		r.tools.Network.ID = state.ID
		if err := r.store.write("tools.json", r.tools); err != nil {
			r.tools.Network.ID = ""
			return err
		}
	}
	return nil
}

func (r *DockerRuntime) cleanHealthProbes(ctx context.Context) error {
	ids, err := r.store.jobs()
	if err != nil {
		return err
	}
	for _, id := range ids {
		receipt, err := r.job(id)
		if err != nil {
			return err
		}
		if receipt.Phase != "health" {
			continue
		}
		state, err := r.engine.inspectSandbox(ctx, receipt.Container)
		if errors.Is(err, errMissing) && receipt.Container.ID != "" {
			if err := r.store.removeJob(id); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		receipt.Container.ID = state.ID
		if err := r.engine.stopSandbox(ctx, receipt.Container); err != nil {
			return err
		}
		if err := r.engine.removeSandbox(ctx, receipt.Container); err != nil {
			return err
		}
		if err := r.store.removeJob(id); err != nil {
			return err
		}
	}
	return nil
}
