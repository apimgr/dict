//go:build !windows

package app

import (
	"context"

	"github.com/apimgr/dict/src/config"
)

func runPlatformService(ctx context.Context, cfg config.ServerConfig) error {
	return runWithContext(ctx, cfg)
}
