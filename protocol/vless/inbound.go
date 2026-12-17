package vless

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/mux"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	VEnc "github.com/sagernet/sing-box/protocol/vless/encryption"
	"github.com/sagernet/sing-box/transport/v2ray"
	"github.com/sagernet/sing-vmess/packetaddr"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.VLESSInboundOptions](registry, C.TypeVLESS, NewInbound)
}

var _ adapter.TCPInjectableInbound = (*Inbound)(nil)

type Inbound struct {
	inbound.Adapter
	ctx               context.Context
	router            adapter.ConnectionRouterEx
	logger            logger.ContextLogger
	listener          *listener.Listener
	users             []option.VLESSUser
	service           *vless.Service[int]
	tlsConfig         tls.ServerConfig
	transport         adapter.V2RayServerTransport
	references        []string
	encryption        *VEnc.Server
	encryptionTimeout time.Duration
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.VLESSInboundOptions) (adapter.Inbound, error) {
	inbound := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeVLESS, tag),
		ctx:     ctx,
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		users:   options.Users,
	}
	if options.Transport != nil && options.Transport.Type == C.V2RayTransportTypeSBXHTTP {
		mode := options.Transport.SBXHTTPOptions.Mode
		if mode == "cdn" {
			if options.TLS == nil || !options.TLS.Enabled || (options.TLS.Reality != nil && options.TLS.Reality.Enabled) {
				return nil, E.New("sbxhttp CDN requires ordinary TLS without Reality")
			}
			if options.Transport.SBXHTTPOptions.VisionInnerTLS || options.Transport.SBXHTTPOptions.Reliable {
				return nil, E.New("sbxhttp CDN uses its own split HTTP/2 transport; vision_inner_tls/reliable are not supported")
			}
			if options.Decryption == "" || options.Decryption == "none" {
				return nil, E.New("sbxhttp CDN requires VLESS Encryption to protect payload across TLS-terminating CDN")
			}
		} else if mode == "" {
			if options.TLS == nil || options.TLS.Reality == nil || !options.TLS.Enabled || !options.TLS.Reality.Enabled {
				return nil, E.New("sbxhttp inbound requires Reality")
			}
		} else {
			return nil, E.New("sbxhttp unknown mode: ", mode)
		}
		if common.PtrValueOrDefault(options.Multiplex).Enabled {
			return nil, E.New("sbxhttp inbound does not support multiplex")
		}
		for _, user := range options.Users {
			if options.Transport.SBXHTTPOptions.Mode == "cdn" && user.Flow != "" {
				return nil, E.New("sbxhttp CDN VLESS ENC requires empty user flow")
			}
			if options.Decryption != "" && options.Decryption != "none" {
				if options.Transport.SBXHTTPOptions.VisionInnerTLS {
					return nil, E.New("sbxhttp decryption conflicts with vision_inner_tls")
				}
				if user.Flow != "" && user.Flow != "xtls-rprx-vision" {
					return nil, E.New("unsupported VLESS decryption flow")
				}
			} else {
				if user.Flow != "" && !(user.Flow == "xtls-rprx-vision" && options.Transport.SBXHTTPOptions.VisionInnerTLS) {
					return nil, E.New("sbxhttp inbound Vision requires private vision_inner_tls or decryption")
				}
				if options.Transport.SBXHTTPOptions.VisionInnerTLS != (user.Flow == "xtls-rprx-vision") {
					return nil, E.New("sbxhttp vision_inner_tls requires every user to use xtls-rprx-vision")
				}
			}
		}
	}
	if options.Transport != nil && options.Transport.Type == C.V2RayTransportTypeSBXHTTP {
		// Pairs with the client-side runtime config audit without exposing keys.
		logger.Info("sbxhttp: VLESS inbound settings replay_v2=", options.Transport.SBXHTTPOptions.Reliable,
			" vision_inner_tls=", options.Transport.SBXHTTPOptions.VisionInnerTLS,
			" vless_enc=", options.Decryption != "" && options.Decryption != "none")
	}
	if options.Decryption != "" && options.Decryption != "none" {
		if options.Transport == nil || options.Transport.Type != C.V2RayTransportTypeSBXHTTP {
			return nil, E.New("experimental decryption requires private SB-XHTTP")
		}
		if options.Transport.SBXHTTPOptions.VisionInnerTLS {
			return nil, E.New("decryption cannot use vision_inner_tls")
		}
		encryptionServer, e := VEnc.ParseServerSpec(options.Decryption)
		if e != nil {
			return nil, E.Cause(e, "parse VLESS decryption")
		}
		inbound.encryptionTimeout = encryptionHandshakeTimeout(options.Transport.SBXHTTPOptions)
		inbound.encryption = encryptionServer
	}
	var err error
	inbound.router, err = mux.NewRouterWithOptions(inbound.router, logger, common.PtrValueOrDefault(options.Multiplex))
	if err != nil {
		return nil, err
	}
	service := vless.NewService[int](logger, adapter.NewUpstreamContextHandler(inbound.newConnectionEx, inbound.newPacketConnectionEx))
	service.UpdateUsers(common.MapIndexed(inbound.users, func(index int, _ option.VLESSUser) int {
		return index
	}), common.Map(inbound.users, func(it option.VLESSUser) string {
		return it.UUID
	}), common.Map(inbound.users, func(it option.VLESSUser) string {
		return it.Flow
	}))
	inbound.service = service
	if options.TLS != nil {
		inbound.tlsConfig, err = tls.NewServerWithOptions(tls.ServerOptions{
			Context: ctx,
			Logger:  logger,
			Options: common.PtrValueOrDefault(options.TLS),
			KTLSCompatible: common.PtrValueOrDefault(options.Transport).Type == "" &&
				!common.PtrValueOrDefault(options.Multiplex).Enabled &&
				common.All(options.Users, func(it option.VLESSUser) bool {
					return it.Flow == ""
				}),
		})
		if err != nil {
			return nil, err
		}
		if options.TLS.Reality != nil && options.TLS.Reality.Enabled && options.TLS.Reality.Handshake.Detour != "" {
			inbound.references = []string{options.TLS.Reality.Handshake.Detour}
		}
	}
	if options.Transport != nil {
		inbound.transport, err = v2ray.NewServerTransport(ctx, logger, common.PtrValueOrDefault(options.Transport), inbound.tlsConfig, (*inboundTransportHandler)(inbound))
		if err != nil {
			return nil, E.Cause(err, "create server transport: ", options.Transport.Type)
		}
	}
	inbound.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: inbound,
	})
	return inbound, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if h.tlsConfig != nil {
		err := h.tlsConfig.Start()
		if err != nil {
			return err
		}
		scope.Add(h.tlsConfig.Close)
	}
	if h.transport == nil {
		err := h.listener.Start()
		if err != nil {
			return err
		}
		scope.Add(h.listener.Close)
		return nil
	}
	scope.Add(h.transport.Close)
	scope.Add(h.listener.Close)
	if common.Contains(h.transport.Network(), N.NetworkTCP) {
		tcpListener, err := h.listener.ListenTCP()
		if err != nil {
			return err
		}
		go func() {
			sErr := h.transport.Serve(tcpListener)
			if sErr != nil && !E.IsClosed(sErr) {
				h.logger.Error("transport serve error: ", sErr)
			}
		}()
	}
	if common.Contains(h.transport.Network(), N.NetworkUDP) {
		udpConn, err := h.listener.ListenUDP()
		if err != nil {
			return err
		}
		go func() {
			sErr := h.transport.ServePacket(udpConn)
			if sErr != nil && !E.IsClosed(sErr) {
				h.logger.Error("transport serve error: ", sErr)
			}
		}()
	}
	return nil
}

func (h *Inbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if h.tlsConfig != nil && h.transport == nil {
		tlsConn, err := tls.ServerHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
			return
		}
		conn = tlsConn
	}
	if h.encryption != nil {
		wrapped, e := runEncryptionHandshake(ctx, conn, h.encryptionTimeout, h.encryption.Handshake)
		if e != nil {
			N.CloseOnHandshakeFailure(conn, onClose, e)
			h.logger.ErrorContext(ctx, E.Cause(e, "VLESS decryption handshake"))
			return
		}
		conn = wrapped
		h.logger.DebugContext(ctx, "VLESS decryption handshake completed")
	}
	err := h.service.NewConnection(adapter.WithContext(ctx, &metadata), conn, metadata.Source, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source))
	}
}

func (h *Inbound) newConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	userIndex, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		N.CloseOnHandshakeFailure(conn, onClose, os.ErrInvalid)
		return
	}
	user := h.users[userIndex].Name
	if user == "" {
		user = F.ToString(userIndex)
	} else {
		metadata.User = user
	}
	h.logger.InfoContext(ctx, "[", user, "] inbound connection to ", metadata.Destination)
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) newPacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	userIndex, loaded := auth.UserFromContext[int](ctx)
	if !loaded {
		N.CloseOnHandshakeFailure(conn, onClose, os.ErrInvalid)
		return
	}
	user := h.users[userIndex].Name
	if user == "" {
		user = F.ToString(userIndex)
	} else {
		metadata.User = user
	}
	if metadata.Destination.Fqdn == packetaddr.SeqPacketMagicAddress {
		metadata.Destination = M.Socksaddr{}
		conn = packetaddr.NewConn(bufio.NewNetPacketConn(conn), metadata.Destination)
		h.logger.InfoContext(ctx, "[", user, "] inbound packet addr connection")
	} else {
		h.logger.InfoContext(ctx, "[", user, "] inbound packet connection to ", metadata.Destination)
	}
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

var _ adapter.V2RayServerTransportHandler = (*inboundTransportHandler)(nil)

type inboundTransportHandler Inbound

func (h *inboundTransportHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Source = source
	metadata.Destination = destination
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	//nolint:staticcheck
	h.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
	(*Inbound)(h).NewConnection(ctx, conn, metadata, onClose)
}

func (h *Inbound) References() ([]string, []string) {
	return h.references, nil
}
