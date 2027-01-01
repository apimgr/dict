package app

import (
	"errors"
	"strings"
	"sync/atomic"

	"github.com/apimgr/dict/src/config"
	"github.com/apimgr/dict/src/svcmgr"
)

type serviceIdentity struct {
	name         string
	organization string
	accountName  string
	launchdLabel string
}

var activeServiceIdentity atomic.Pointer[serviceIdentity]

func resolveServiceIdentity(metadata config.BuildMetadata) (serviceIdentity, error) {
	name := strings.TrimSpace(metadata.InternalName)
	organization := strings.TrimSpace(metadata.InternalOrg)
	if !svcmgr.ValidServiceName(name) || !svcmgr.ValidServiceName(organization) {
		return serviceIdentity{}, errors.New("resolved internal service identity is missing or invalid")
	}
	launchdLabel := "io.github." + organization + "." + name
	if !svcmgr.ValidServiceName(launchdLabel) {
		return serviceIdentity{}, errors.New("resolved launchd service identity is invalid")
	}
	return serviceIdentity{
		name: name, organization: organization, accountName: strings.ToLower(name), launchdLabel: launchdLabel,
	}, nil
}

func configureServiceIdentity(metadata config.BuildMetadata) error {
	if strings.TrimSpace(metadata.InternalName) == "" && strings.TrimSpace(metadata.InternalOrg) == "" {
		activeServiceIdentity.Store(nil)
		return nil
	}
	identity, err := resolveServiceIdentity(metadata)
	if err != nil {
		activeServiceIdentity.Store(nil)
		return err
	}
	activeServiceIdentity.Store(&identity)
	return nil
}

func currentServiceIdentity() (serviceIdentity, error) {
	identity := activeServiceIdentity.Load()
	if identity == nil {
		return serviceIdentity{}, errors.New("resolved internal service identity is unavailable")
	}
	return *identity, nil
}
