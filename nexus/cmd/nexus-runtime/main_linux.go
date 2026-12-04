package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/xmahdi1/nexus/internal/toolruntime"
)

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "nexus-runtime takes no arguments")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := toolruntime.ServeHelper(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "Nexus tool runtime could not start. Check the installation mounts and Docker capabilities.")
		os.Exit(1)
	}
}
