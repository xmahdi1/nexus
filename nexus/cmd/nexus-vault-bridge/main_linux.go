package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/xmahdi1/nexus/internal/vault"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: nexus-vault-bridge CONNECTION_ID PORT")
	}
	port, err := strconv.Atoi(os.Args[2])
	if err != nil {
		log.Fatal("invalid Vault connector port")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := vault.ServeWorkloadBridge(ctx, os.Args[1], port); err != nil {
		log.Fatal(err)
	}
}
