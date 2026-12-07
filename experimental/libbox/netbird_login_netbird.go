//go:build with_netbird

package libbox

import (
	"context"

	"github.com/netbirdio/netbird/client/embed"
)

const netBirdIncluded = true

type embedLoginFlow struct {
	flow *embed.LoginFlow
}

func newNetBirdLoginFlow(ctx context.Context, options netBirdLoginOptions) (netBirdLoginFlow, error) {
	flow, err := embed.NewLoginFlow(ctx, embed.LoginOptions{
		ManagementURL:    options.managementURL,
		PreferDeviceFlow: options.preferDeviceFlow,
		LoginHint:        options.loginHint,
		SessionExtend:    options.sessionExtend,
		ConfigPath:       options.configPath,
	})
	if err != nil {
		return nil, err
	}
	return &embedLoginFlow{flow: flow}, nil
}

func (f *embedLoginFlow) kind() string {
	return f.flow.Kind()
}

func (f *embedLoginFlow) start(ctx context.Context) (*NetBirdLoginInfo, error) {
	info, err := f.flow.Start(ctx)
	if err != nil {
		return nil, err
	}
	return &NetBirdLoginInfo{
		Kind:               f.flow.Kind(),
		URL:                info.URL,
		UserCode:           info.UserCode,
		ExpiresAtUnixMilli: info.ExpiresAt.UnixMilli(),
	}, nil
}

func (f *embedLoginFlow) wait(ctx context.Context) (string, error) {
	return f.flow.Wait(ctx)
}

func (f *embedLoginFlow) close() {
	f.flow.Close()
}
