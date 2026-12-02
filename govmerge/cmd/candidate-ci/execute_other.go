//go:build !linux

package main

import (
	"context"
	"fmt"
	sub "github.com/Upside-Foundation/release-tools/govmerge/submission"
)

func executeCheck(context.Context, sub.CIRecipe, []byte, string) ([]byte, int, error) {
	return nil, -1, fmt.Errorf("CI execution requires the supported isolated Linux runner")
}
