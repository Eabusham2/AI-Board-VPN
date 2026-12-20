//go:build darwin && !ios

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"router-vpn/internal/common"
	"router-vpn/internal/mobilemultihop"
)

func init() { speedLabTransportUtility = runMacTransportLab }

// This explicit, non-interactive measurement takes its own enrollment over
// stdin. It cannot read installed profiles or change a connected app session.
type macTransportTest struct {
	Bundle     profileBundle                       `json:"bundle"`
	Test       mobilemultihop.TransportMeasurement `json:"test"`
	Transports []string                            `json:"transports,omitempty"`
	Base       string                              `json:"base,omitempty"`
	ParallelH3 bool                                `json:"mac_naive_h3_parallel,omitempty"`
	HomeLAN    bool                                `json:"allow_test_lan"`
}

func (q macTransportTest) modes() ([]string, error) {
	if q.ParallelH3 && q.Test.Mode != "naive-h3" && !slices.Contains(q.Transports, "naive-h3") || q.Test.Node != "" || !q.HomeLAN || (q.Test.Mode == "custom") != (len(q.Transports) > 0) ||
		common.ValidateCustomTransports(q.Transports) != nil {
		return nil, mobilemultihop.ErrTransportMeasurement
	}
	if q.Test.Mode == "all" {
		if q.Test.Component != "" {
			return nil, mobilemultihop.ErrTransportMeasurement
		}
		var result []string
		for _, v := range desktopNodeALLCandidates([]string{q.Base}) {
			result = append(result, v.RuntimeID)
		}
		if len(result) == 0 {
			return nil, mobilemultihop.ErrTransportMeasurement
		}
		return result, nil
	}
	if q.Base != "" || q.Test.Validate() != nil {
		return nil, mobilemultihop.ErrTransportMeasurement
	}
	return []string{q.Test.Mode}, nil
}

func runMacTransportLab() error {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() {
		return errors.New("run Speed Lab as the signed-in desktop user")
	}
	const limit = 32 << 20
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	defer clear(raw)
	var q macTransportTest
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &q) != nil {
		return mobilemultihop.ErrTransportMeasurement
	}
	modes, err := q.modes()
	if err != nil {
		return err
	}
	p, err := q.Bundle.selectedProfile()
	if err != nil || !p.HomeLANAccess || p.Endpoint != q.Test.EnrolledHost || p.External != nil || p.MultihopEnabled || len(p.MultihopNodes) > 0 ||
		p.KillSwitchPolicy == "always" || desktopHasAppRouting(p) {
		return errors.New("transport test requires the matching private paired node")
	}
	// The dedicated private test path is separate from the desktop data root.
	// Respect the ordinary import's identity and filenames, including CUSTOM.
	root, err := os.MkdirTemp("", "routervpn-speed-lab-")
	if err != nil {
		return errors.New("private Speed Lab workspace unavailable")
	}
	defer os.RemoveAll(root)
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return errors.New("private Speed Lab directory unavailable")
	}
	stage, err := newStagedBundle(root, p.ID)
	if err != nil {
		return errors.New("could not open private Speed Lab workspace")
	}
	defer stage.cleanup()
	if stage.writeProfiles(q.Bundle.Profiles) != nil || stage.validateNodeProfile(&p) != nil ||
		stage.commit(root, p.ID) != nil {
		return errors.New("original enrollment did not pass app import checks")
	}
	p.CustomTransports = append([]string(nil), q.Transports...)
	p.MacNaiveH3Parallel = q.ParallelH3
	if p.StartLayer != "" && p.StartLayer != "off" || p.SocksEnabled || p.I2PWeb || p.DAITAEnabled || p.JumboTUN {
		return errors.New("test bundle must have optional services and start layers off")
	}
	self, err := os.Executable()
	if err != nil {
		return errors.New("no application package")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 105*time.Second)
	defer cancel()
	native, err := verifyBundledNativeContext(ctx, filepath.Dir(self))
	if err != nil {
		return errors.New("the app's original native runtime could not be verified")
	}
	for _, mode := range modes {
		spec := q.Test
		spec.Mode = mode
		if spec.Validate() != nil {
			return mobilemultihop.ErrTransportMeasurement
		}
		compileMode := mode
		if mode == "direct" {
			compileMode = "wg"
		}
		files, err := readDesktopSelectedNodeAssets(root, p, compileMode)
		if err != nil {
			return errors.New("requested transport assets absent")
		}
		node, endpoint, err := compileDesktopNode(ctx, standaloneNodeProfile(p), compileMode, files, nil, nil)
		for _, v := range files {
			clear(v)
		}
		if err != nil || endpoint != spec.EnrolledHost {
			return errors.New("app rejected the requested transport graph")
		}
		spec.Node, err = node.LaunchInput()
		if err != nil {
			return errors.New("could not seal the original node")
		}
		if _, err = spec.MeasurementGraph("darwin"); err != nil {
			return err
		}
		input, err := json.Marshal(spec)
		if err != nil {
			return mobilemultihop.ErrTransportMeasurement
		}
		command := exec.CommandContext(ctx, native, "routervpn-speed-lab")
		command.Dir = root
		command.Stdin = bytes.NewReader(input)
		command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=" + root, "TMPDIR=" + root}
		var output bytes.Buffer
		command.Stdout = &output
		err = command.Run()
		clear(input)
		if err != nil {
			return errors.New("the native measurement did not retire normally")
		}
		var receipt struct {
			Component string `json:"component"`
			Mode      string `json:"mode"`
			Phase     string `json:"phase"`
			OK        bool   `json:"ok"`
			Failure   string `json:"failure"`
		}
		if output.Len() > 1<<20 || json.Unmarshal(output.Bytes(), &receipt) != nil || receipt.Mode != mode || receipt.Component != spec.Component || receipt.Phase != spec.Phase {
			return errors.New("measurement receipt unavailable")
		}
		// Retry only a clean, failed startup of the other authenticated ALL carrier.
		if !receipt.OK && receipt.Failure == "startup" && mode != modes[len(modes)-1] {
			continue
		}
		if _, err = output.WriteTo(os.Stdout); err != nil {
			return err
		}
		if !receipt.OK {
			return errors.New("native Speed Lab measurement incomplete")
		}
		return nil
	}
	return errors.New("no authenticated transport became available")
}
