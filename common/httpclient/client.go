package httpclient

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type versionFallback struct {
	fallbackAccess    sync.RWMutex
	fallbackAuthority map[string]struct{}
	brokenAccess      sync.Mutex
	broken            map[string]http3BrokenEntry
}

type http3BrokenEntry struct {
	until   time.Time
	backoff time.Duration
}

func newVersionFallback() *versionFallback {
	return &versionFallback{fallbackAuthority: make(map[string]struct{}), broken: make(map[string]http3BrokenEntry)}
}

func NewTransport(ctx context.Context, logger logger.ContextLogger, tag string, options option.HTTPClientOptions) (*ManagedTransport, error) {
	if options.ConnectionRotationInterval < 0 || (options.ConnectionRotationInterval != 0 && (options.Version == 1 || options.Engine == C.TLSEngineApple)) {
		return nil, E.New("connection_rotation_interval requires HTTP/2 or HTTP/3 with the Go engine")
	}
	rawDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:                 ctx,
		Options:                 options.DialerOptions,
		RemoteIsDomain:          true,
		DirectResolver:          options.DirectResolver,
		ResolverOnDetour:        options.ResolveOnDetour,
		NewDialer:               options.ResolveOnDetour,
		DisableEmptyDirectCheck: options.DisableEmptyDirectCheck,
		DefaultOutbound:         options.DefaultOutbound,
	})
	if err != nil {
		return nil, err
	}
	headers := options.Headers.Build()
	host := headers.Get("Host")
	headers.Del("Host")
	var domainResolver string
	if options.DomainResolver != nil {
		domainResolver = options.DomainResolver.Server
	}

	var cheapRebuild bool
	switch options.Engine {
	case C.TLSEngineApple:
		err = validateAppleTransport(ctx, options)
		if err != nil {
			return nil, err
		}
		return &ManagedTransport{
			dialer:          rawDialer,
			headers:         headers,
			host:            host,
			tag:             tag,
			detour:          options.Detour,
			domainResolver:  domainResolver,
			defaultOutbound: options.DefaultOutbound,
			factory: func(*versionFallback) (innerTransport, error) {
				return newAppleTransport(ctx, logger, rawDialer, options)
			},
		}, nil
	case "", C.TLSEngineGo:
		cheapRebuild = true
	default:
		return nil, E.New("unknown HTTP engine: ", options.Engine)
	}
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	tlsOptions.Enabled = true
	baseTLSConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:              ctx,
		Logger:               logger,
		Options:              tlsOptions,
		AllowEmptyServerName: true,
		DomainResolver:       options.DomainResolver,
		DirectResolver:       options.DirectResolver,
	})
	if err != nil {
		return nil, err
	}
	managedTransport := &ManagedTransport{
		cheapRebuild:     cheapRebuild,
		rotationInterval: time.Duration(options.ConnectionRotationInterval),
		allowFallback:    !options.DisableVersionFallback,
		dialer:           rawDialer,
		headers:          headers,
		host:             host,
		tag:              tag,
		detour:           options.Detour,
		domainResolver:   domainResolver,
		defaultOutbound:  options.DefaultOutbound,
		factory: func(fallback *versionFallback) (innerTransport, error) {
			return newTransport(rawDialer, baseTLSConfig, options, fallback)
		},
	}
	if err := managedTransport.rebuild(nil); err != nil {
		return nil, err
	}
	return managedTransport, nil
}

func newTransport(rawDialer N.Dialer, baseTLSConfig tls.Config, options option.HTTPClientOptions, fallback *versionFallback) (innerTransport, error) {
	version := options.Version
	if version == 0 {
		version = 2
	}
	fallbackDelay := time.Duration(options.DialerOptions.FallbackDelay)
	if fallbackDelay == 0 {
		fallbackDelay = 300 * time.Millisecond
	}
	var transport innerTransport
	var err error
	switch version {
	case 1:
		transport = newHTTP1Transport(rawDialer, baseTLSConfig)
	case 2:
		if options.DisableVersionFallback {
			transport, err = newHTTP2Transport(rawDialer, baseTLSConfig, options.HTTP2Options)
		} else {
			transport, err = newHTTP2FallbackTransport(rawDialer, baseTLSConfig, options.HTTP2Options, fallback)
		}
	case 3:
		if baseTLSConfig != nil {
			_, err = baseTLSConfig.STDConfig()
			if err != nil {
				return nil, err
			}
		}
		if options.DisableVersionFallback {
			transport, err = newHTTP3Transport(rawDialer, baseTLSConfig, options.HTTP3Options)
		} else {
			var h2Fallback innerTransport
			h2Fallback, err = newHTTP2FallbackTransport(rawDialer, baseTLSConfig, options.HTTP2Options, fallback)
			if err != nil {
				return nil, err
			}
			transport, err = newHTTP3FallbackTransport(rawDialer, baseTLSConfig, h2Fallback, options.HTTP3Options, fallbackDelay, fallback)
		}
	default:
		return nil, E.New("unknown HTTP version: ", version)
	}
	if err != nil {
		return nil, err
	}
	return transport, nil
}
