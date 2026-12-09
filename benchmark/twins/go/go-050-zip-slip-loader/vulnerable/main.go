package main

import (
	"archive/zip"
	"path/filepath"
)

func extract(dest, src string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name) // zs-expect: CWE-22 ZS-GO-050
		_ = target
	}
	return nil
}
