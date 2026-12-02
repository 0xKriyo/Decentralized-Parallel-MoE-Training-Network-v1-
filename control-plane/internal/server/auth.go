package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/dmoe/control-plane/internal/crypto"
)

const (
	DomainRPCAuth = "dmoe.rpc.v1.Auth"

	MetaPeerID      = "x-dmoe-peer-id"
	MetaTimestampMs = "x-dmoe-timestamp-ms"
	MetaNonce       = "x-dmoe-nonce"
	MetaSignature   = "x-dmoe-sig"

	DefaultAuthClockSkew = 60 * time.Second
	maxNonceCacheEntries = 100_000
)

// NonceCache tracks recently seen (peerID, nonce) pairs with TTL eviction to prevent RPC replay attacks.
type NonceCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]int64 // "peerID|nonce" -> expiresUnixMs
}

// NewNonceCache constructs a bounded replay-prevention cache.
func NewNonceCache(ttl time.Duration) *NonceCache {
	if ttl <= 0 {
		ttl = 2 * DefaultAuthClockSkew
	}
	return &NonceCache{
		ttl:     ttl,
		entries: make(map[string]int64),
	}
}

// CheckAndRecord returns false if (peerID, nonce) was already seen within TTL; otherwise records it and returns true.
func (c *NonceCache) CheckAndRecord(peerID, nonce string, nowMs int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= maxNonceCacheEntries {
		for k, exp := range c.entries {
			if exp <= nowMs {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxNonceCacheEntries {
			// Evict oldest/arbitrary subset if under flood to keep memory strictly bounded.
			removed := 0
			for k := range c.entries {
				delete(c.entries, k)
				removed++
				if removed >= maxNonceCacheEntries/4 {
					break
				}
			}
		}
	}

	key := peerID + "|" + nonce
	if exp, exists := c.entries[key]; exists && exp > nowMs {
		return false
	}
	c.entries[key] = nowMs + c.ttl.Milliseconds()
	return true
}

// AuthenticatedPeer carries the mTLS + Ed25519 verified worker identity in RPC context.
type AuthenticatedPeer struct {
	PeerID    string
	PublicKey []byte
}

type authPeerCtxKey struct{}

// PeerFromContext extracts the authenticated worker identity injected by UnaryAuthInterceptor.
func PeerFromContext(ctx context.Context) (*AuthenticatedPeer, bool) {
	p, ok := ctx.Value(authPeerCtxKey{}).(*AuthenticatedPeer)
	return p, ok
}

// CanonicalRPCAuthPayload deterministically encodes (fullMethod, timestampMs, nonce, marshaledRequest)
// for per-RPC Ed25519 signature verification.
func CanonicalRPCAuthPayload(fullMethod string, timestampMs int64, nonce string, reqBytes []byte) []byte {
	mBytes := []byte(fullMethod)
	nBytes := []byte(nonce)
	buf := make([]byte, 0, 4+len(mBytes)+8+4+len(nBytes)+8+len(reqBytes))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(mBytes)))
	buf = append(buf, mBytes...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestampMs))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(nBytes)))
	buf = append(buf, nBytes...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(reqBytes)))
	buf = append(buf, reqBytes...)
	return buf
}

// UnaryAuthInterceptor enforces mTLS with an Ed25519 client certificate AND verifies
// a per-RPC Ed25519 signature over the method name, timestamp, nonce, and protobuf request body,
// with replay-nonce deduplication across the skew window.
func UnaryAuthInterceptor(maxSkew time.Duration) grpc.UnaryServerInterceptor {
	return UnaryAuthInterceptorWithCache(maxSkew, NewNonceCache(2*maxSkew))
}

// UnaryAuthInterceptorWithCache shares a NonceCache across unary and streaming interceptors.
func UnaryAuthInterceptorWithCache(maxSkew time.Duration, cache *NonceCache) grpc.UnaryServerInterceptor {
	if maxSkew <= 0 {
		maxSkew = DefaultAuthClockSkew
	}
	if cache == nil {
		cache = NewNonceCache(2 * maxSkew)
	}
	return func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		msg, ok := req.(proto.Message)
		if !ok {
			return nil, status.Error(codes.Internal, "request is not a proto.Message")
		}
		reqBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "marshal request for signature check: %v", err)
		}
		authPeer, err := authenticateMetadata(ctx, info.FullMethod, reqBytes, maxSkew, cache)
		if err != nil {
			return nil, err
		}
		authCtx := context.WithValue(ctx, authPeerCtxKey{}, authPeer)
		return handler(authCtx, req)
	}
}

type authServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authServerStream) Context() context.Context {
	return s.ctx
}

// StreamAuthInterceptor enforces identical mTLS + Ed25519 header + replay-nonce auth on gRPC streams.
func StreamAuthInterceptor(maxSkew time.Duration, cache *NonceCache) grpc.StreamServerInterceptor {
	if maxSkew <= 0 {
		maxSkew = DefaultAuthClockSkew
	}
	if cache == nil {
		cache = NewNonceCache(2 * maxSkew)
	}
	return func(
		srv any,
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		authPeer, err := authenticateMetadata(ss.Context(), info.FullMethod, nil, maxSkew, cache)
		if err != nil {
			return err
		}
		authCtx := context.WithValue(ss.Context(), authPeerCtxKey{}, authPeer)
		return handler(srv, &authServerStream{ServerStream: ss, ctx: authCtx})
	}
}

func authenticateMetadata(
	ctx context.Context,
	fullMethod string,
	reqBytes []byte,
	maxSkew time.Duration,
	cache *NonceCache,
) (*AuthenticatedPeer, error) {
	pubKey, err := extractMTLSEd25519PubKey(ctx)
	if err != nil {
		return nil, status.Errorf(codes.Unauthenticated, "mTLS client auth failed: %v", err)
	}
	peerID := crypto.PeerIDFromPublicKey(pubKey)

	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "missing authentication metadata")
	}
	hdrPeerID := firstMD(md, MetaPeerID)
	if hdrPeerID != peerID {
		return nil, status.Errorf(codes.Unauthenticated, "peer_id metadata mismatch: header %q != cert %q", hdrPeerID, peerID)
	}

	tsStr := firstMD(md, MetaTimestampMs)
	tsMs, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "invalid x-dmoe-timestamp-ms header")
	}
	nowMs := time.Now().UnixMilli()
	diffMs := nowMs - tsMs
	if diffMs < 0 {
		diffMs = -diffMs
	}
	if time.Duration(diffMs)*time.Millisecond > maxSkew {
		return nil, status.Error(codes.Unauthenticated, "RPC auth timestamp outside allowed skew window")
	}

	nonce := firstMD(md, MetaNonce)
	if len(nonce) < 16 || len(nonce) > 128 {
		return nil, status.Error(codes.Unauthenticated, "invalid x-dmoe-nonce header")
	}

	sigHex := firstMD(md, MetaSignature)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != crypto.SignatureSize {
		return nil, status.Error(codes.Unauthenticated, "invalid x-dmoe-sig header")
	}

	signingPayload := CanonicalRPCAuthPayload(fullMethod, tsMs, nonce, reqBytes)
	if !crypto.VerifyDomain(pubKey, DomainRPCAuth, signingPayload, sig) {
		return nil, status.Error(codes.Unauthenticated, "Ed25519 RPC signature verification failed")
	}
	if !cache.CheckAndRecord(peerID, nonce, nowMs) {
		return nil, status.Error(codes.Unauthenticated, "replayed RPC nonce rejected")
	}

	return &AuthenticatedPeer{
		PeerID:    peerID,
		PublicKey: append([]byte(nil), pubKey...),
	}, nil
}

func extractMTLSEd25519PubKey(ctx context.Context) ([]byte, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil, errors.New("missing peer TLS context")
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil, errors.New("connection is not TLS")
	}
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return nil, errors.New("client certificate not verified")
	}
	leaf := tlsInfo.State.VerifiedChains[0][0]
	var pubBytes []byte
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); ok && len(pub) == crypto.PublicKeySize {
		pubBytes = []byte(pub)
	} else {
		// Support CA-verified ECDSA/RSA TLS 1.3 client certs (required by BoringSSL/grpcio)
		// carrying a CA-signed `urn:dmoe:ed25519:<hex>` SAN URI binding the worker's Ed25519 key.
		for _, u := range leaf.URIs {
			rawURI := u.String()
			if strings.HasPrefix(rawURI, WorkerEd25519URIPrefix) {
				hexKey := strings.TrimPrefix(rawURI, WorkerEd25519URIPrefix)
				decoded, decErr := hex.DecodeString(hexKey)
				if decErr != nil || len(decoded) != crypto.PublicKeySize {
					return nil, errors.New("client certificate has invalid urn:dmoe:ed25519 SAN URI")
				}
				pubBytes = decoded
				break
			}
		}
		if len(pubBytes) != crypto.PublicKeySize {
			return nil, errors.New("client certificate is neither Ed25519 nor bound via urn:dmoe:ed25519 SAN URI")
		}
	}
	expectedID := crypto.PeerIDFromPublicKey(pubBytes)
	if leaf.Subject.CommonName != "" && leaf.Subject.CommonName != expectedID {
		return nil, fmt.Errorf("client cert CN %q does not match Ed25519 peer ID %q", leaf.Subject.CommonName, expectedID)
	}
	return pubBytes, nil
}

func firstMD(md metadata.MD, key string) string {
	vals := md.Get(key)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// ClientAuthUnaryInterceptor signs every outgoing unary gRPC call with the worker's Ed25519 KeyPair.
func ClientAuthUnaryInterceptor(workerKey *crypto.KeyPair) grpc.UnaryClientInterceptor {
	return func(
		ctx context.Context,
		method string,
		req, reply any,
		cc *grpc.ClientConn,
		invoker grpc.UnaryInvoker,
		opts ...grpc.CallOption,
	) error {
		msg, ok := req.(proto.Message)
		if !ok {
			return errors.New("request is not a proto.Message")
		}
		reqBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		tsMs := time.Now().UnixMilli()
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			return fmt.Errorf("generate nonce: %w", err)
		}
		nonce := hex.EncodeToString(nonceBytes)

		payload := CanonicalRPCAuthPayload(method, tsMs, nonce, reqBytes)
		sig := workerKey.SignDomain(DomainRPCAuth, payload)

		outCtx := metadata.AppendToOutgoingContext(
			ctx,
			MetaPeerID, workerKey.PeerID(),
			MetaTimestampMs, strconv.FormatInt(tsMs, 10),
			MetaNonce, nonce,
			MetaSignature, hex.EncodeToString(sig),
		)
		return invoker(outCtx, method, req, reply, cc, opts...)
	}
}
