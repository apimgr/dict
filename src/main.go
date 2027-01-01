package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/apimgr/dict/src/app"
	"github.com/apimgr/dict/src/config"
)

func main() {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(app.ExitCode(err))
	}
	cfg.Metadata = config.BuildMetadata{
		Version: Version, CommitID: CommitID, BuildEpoch: BuildEpoch, OfficialSite: OfficialSite,
		InternalName: InternalName, InternalOrg: InternalOrg,
	}
	ctx := context.Background()
	if err := app.Run(ctx, cfg); err != nil {
		if app.IsRestarted(err) {
			return
		}
		log.Print(err)
		os.Exit(app.ExitCode(err))
	}
}
