package dpuproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"

	system "github.com/openconfig/gnoi/system"
	testcert "github.com/sonic-net/sonic-gnmi/testdata/tls"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type testSystemServer struct {
	system.UnimplementedSystemServer
}

func (testSystemServer) Time(context.Context, *system.TimeRequest) (*system.TimeResponse, error) {
	return &system.TimeResponse{Time: 1234567890}, nil
}

func TestDPUProxyGetConnectionWithSelfSignedTLS(t *testing.T) {
	certificate, err := testcert.NewCert()
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS12,
	})))
	system.RegisterSystemServer(server, &testSystemServer{})
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewDPUProxy(nil)
	conn, err := proxy.getConnection(context.Background(), "0", host, []string{port})
	if err != nil {
		t.Fatalf("getConnection() failed against self-signed TLS server: %v", err)
	}
	if conn == nil {
		t.Fatal("getConnection() returned a nil connection")
	}
	t.Cleanup(func() { conn.Close() })
}

func TestExtractTargetMetadata_NoMetadata(t *testing.T) {
	ctx := context.Background()
	meta := ExtractTargetMetadata(ctx)

	if meta.HasMetadata {
		t.Error("Expected HasMetadata to be false when no metadata present")
	}

	if meta.TargetType != "" {
		t.Errorf("Expected empty TargetType, got: %s", meta.TargetType)
	}

	if meta.TargetIndex != "" {
		t.Errorf("Expected empty TargetIndex, got: %s", meta.TargetIndex)
	}

	if meta.IsDPUTarget() {
		t.Error("Expected IsDPUTarget to be false when no metadata present")
	}
}

func TestExtractTargetMetadata_OnlyTargetType(t *testing.T) {
	md := metadata.New(map[string]string{
		MetadataKeyTargetType: "dpu",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	meta := ExtractTargetMetadata(ctx)

	if !meta.HasMetadata {
		t.Error("Expected HasMetadata to be true")
	}

	if meta.TargetType != "dpu" {
		t.Errorf("Expected TargetType='dpu', got: %s", meta.TargetType)
	}

	if meta.TargetIndex != "" {
		t.Errorf("Expected empty TargetIndex, got: %s", meta.TargetIndex)
	}

	if !meta.IsDPUTarget() {
		t.Error("Expected IsDPUTarget to be true")
	}
}

func TestExtractTargetMetadata_OnlyTargetIndex(t *testing.T) {
	md := metadata.New(map[string]string{
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	meta := ExtractTargetMetadata(ctx)

	if !meta.HasMetadata {
		t.Error("Expected HasMetadata to be true")
	}

	if meta.TargetType != "" {
		t.Errorf("Expected empty TargetType, got: %s", meta.TargetType)
	}

	if meta.TargetIndex != "0" {
		t.Errorf("Expected TargetIndex='0', got: %s", meta.TargetIndex)
	}

	if meta.IsDPUTarget() {
		t.Error("Expected IsDPUTarget to be false when TargetType is not 'dpu'")
	}
}

func TestExtractTargetMetadata_BothFields(t *testing.T) {
	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "dpu",
		MetadataKeyTargetIndex: "3",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	meta := ExtractTargetMetadata(ctx)

	if !meta.HasMetadata {
		t.Error("Expected HasMetadata to be true")
	}

	if meta.TargetType != "dpu" {
		t.Errorf("Expected TargetType='dpu', got: %s", meta.TargetType)
	}

	if meta.TargetIndex != "3" {
		t.Errorf("Expected TargetIndex='3', got: %s", meta.TargetIndex)
	}

	if !meta.IsDPUTarget() {
		t.Error("Expected IsDPUTarget to be true")
	}
}

func TestExtractTargetMetadata_NonDPUTarget(t *testing.T) {
	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "npu",
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	meta := ExtractTargetMetadata(ctx)

	if !meta.HasMetadata {
		t.Error("Expected HasMetadata to be true")
	}

	if meta.TargetType != "npu" {
		t.Errorf("Expected TargetType='npu', got: %s", meta.TargetType)
	}

	if meta.IsDPUTarget() {
		t.Error("Expected IsDPUTarget to be false for non-dpu target type")
	}
}

func TestExtractTargetMetadata_MultipleValues(t *testing.T) {
	md := metadata.MD{
		MetadataKeyTargetType:  []string{"dpu", "npu"},
		MetadataKeyTargetIndex: []string{"0", "1", "2"},
	}
	ctx := metadata.NewIncomingContext(context.Background(), md)
	meta := ExtractTargetMetadata(ctx)

	if !meta.HasMetadata {
		t.Error("Expected HasMetadata to be true")
	}

	// Should take the first value
	if meta.TargetType != "dpu" {
		t.Errorf("Expected TargetType='dpu' (first value), got: %s", meta.TargetType)
	}

	if meta.TargetIndex != "0" {
		t.Errorf("Expected TargetIndex='0' (first value), got: %s", meta.TargetIndex)
	}
}

func TestDPUProxy_UnaryInterceptor_NoMetadata(t *testing.T) {
	proxy := NewDPUProxy(nil) // No resolver needed for this test
	interceptor := proxy.UnaryInterceptor()

	handlerCalled := false
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		handlerCalled = true
		return "response", nil
	}

	ctx := context.Background()
	resp, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{FullMethod: "/test.Service/Method"}, handler)

	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}

	if !handlerCalled {
		t.Error("Expected handler to be called")
	}

	if resp != "response" {
		t.Errorf("Expected 'response', got: %v", resp)
	}
}

func TestDPUProxy_UnaryInterceptor_WithDPUMetadata(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.UnaryInterceptor()

	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		t.Error("Handler should not be called for non-forwardable gNMI method with DPU metadata")
		return nil, nil
	}

	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "dpu",
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	// /gnmi.gNMI/Get is not in the forwardable registry, should be rejected
	resp, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{FullMethod: "/gnmi.gNMI/Get"}, handler)

	if err == nil {
		t.Error("Expected error for non-forwardable gNMI method with DPU metadata")
	}

	if resp != nil {
		t.Errorf("Expected nil response, got: %v", resp)
	}

	// Check that error is Unimplemented
	st, ok := status.FromError(err)
	if !ok {
		t.Errorf("Expected gRPC status error, got: %v", err)
	}
	if st.Code() != codes.Unimplemented {
		t.Errorf("Expected Unimplemented code, got: %v", st.Code())
	}
}

func TestDPUProxy_UnaryInterceptor_WithNonDPUMetadata(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.UnaryInterceptor()

	handlerCalled := false
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		handlerCalled = true
		return "response", nil
	}

	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "npu",
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	resp, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{FullMethod: "/gnmi.gNMI/Get"}, handler)

	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}

	if !handlerCalled {
		t.Error("Expected handler to be called")
	}

	if resp != "response" {
		t.Errorf("Expected 'response', got: %v", resp)
	}
}

// mockServerStream is a minimal implementation of grpc.ServerStream for testing
type mockServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (m *mockServerStream) Context() context.Context {
	return m.ctx
}

func TestDPUProxy_StreamInterceptor_NoMetadata(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.StreamInterceptor()

	handlerCalled := false
	handler := func(srv interface{}, ss grpc.ServerStream) error {
		handlerCalled = true
		return nil
	}

	ctx := context.Background()
	ss := &mockServerStream{ctx: ctx}

	err := interceptor(nil, ss, &grpc.StreamServerInfo{FullMethod: "/test.Service/Method"}, handler)

	if err != nil {
		t.Errorf("Expected no error, got: %v", err)
	}

	if !handlerCalled {
		t.Error("Expected handler to be called")
	}
}

func TestDPUProxy_StreamInterceptor_WithDPUMetadata(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.StreamInterceptor()

	handler := func(srv interface{}, ss grpc.ServerStream) error {
		t.Error("Handler should not be called for non-forwardable gNMI method with DPU metadata")
		return nil
	}

	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "dpu",
		MetadataKeyTargetIndex: "2",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	ss := &mockServerStream{ctx: ctx}

	// /gnmi.gNMI/Subscribe is not in the forwardable registry, should be rejected
	err := interceptor(nil, ss, &grpc.StreamServerInfo{FullMethod: "/gnmi.gNMI/Subscribe"}, handler)

	if err == nil {
		t.Error("Expected error for non-forwardable gNMI method with DPU metadata")
	}

	// Check that error is Unimplemented
	st, ok := status.FromError(err)
	if !ok {
		t.Errorf("Expected gRPC status error, got: %v", err)
	}
	if st.Code() != codes.Unimplemented {
		t.Errorf("Expected Unimplemented code, got: %v", st.Code())
	}
}

func TestNewDPUProxy(t *testing.T) {
	proxy := NewDPUProxy(nil)

	if proxy == nil {
		t.Error("Expected non-nil DPUProxy")
	}

	// Verify it implements the Interceptor interface by checking methods exist
	_ = proxy.UnaryInterceptor()
	_ = proxy.StreamInterceptor()
}

func TestDPUProxy_UnaryInterceptor_NonForwardableMethod(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.UnaryInterceptor()

	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		t.Error("Handler should not be called for non-forwardable method with DPU metadata")
		return nil, nil
	}

	// Use DPU metadata with a non-forwardable method
	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "dpu",
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	// Use a method that's not in the forwardable registry
	resp, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{FullMethod: "/some.Service/NonForwardable"}, handler)

	if err == nil {
		t.Error("Expected error for non-forwardable method with DPU metadata")
	}

	if resp != nil {
		t.Errorf("Expected nil response, got: %v", resp)
	}

	// Check that error is Unimplemented
	st, ok := status.FromError(err)
	if !ok {
		t.Errorf("Expected gRPC status error, got: %v", err)
	}
	if st.Code() != codes.Unimplemented {
		t.Errorf("Expected Unimplemented code, got: %v", st.Code())
	}
}

func TestDPUProxy_StreamInterceptor_NonForwardableMethod(t *testing.T) {
	proxy := NewDPUProxy(nil)
	interceptor := proxy.StreamInterceptor()

	handler := func(srv interface{}, ss grpc.ServerStream) error {
		t.Error("Handler should not be called for non-forwardable method with DPU metadata")
		return nil
	}

	// Use DPU metadata with a non-forwardable method
	md := metadata.New(map[string]string{
		MetadataKeyTargetType:  "dpu",
		MetadataKeyTargetIndex: "0",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)
	ss := &mockServerStream{ctx: ctx}

	err := interceptor(nil, ss, &grpc.StreamServerInfo{FullMethod: "/some.Service/NonForwardable"}, handler)

	if err == nil {
		t.Error("Expected error for non-forwardable method with DPU metadata")
	}

	// Check that error is Unimplemented
	st, ok := status.FromError(err)
	if !ok {
		t.Errorf("Expected gRPC status error, got: %v", err)
	}
	if st.Code() != codes.Unimplemented {
		t.Errorf("Expected Unimplemented code, got: %v", st.Code())
	}
}

// TestAllForwardToDPUMethodsHaveHandlers validates that every method registered
// as ForwardToDPU in defaultForwardableMethods has a corresponding forwarding
// handler implemented.
func TestAllForwardToDPUMethodsHaveHandlers(t *testing.T) {
	unaryHandled := map[string]bool{
		"/gnoi.system.System/Time": true,
		"/gnoi.os.OS/Verify":       true,
		"/gnoi.os.OS/Activate":     true,
	}

	streamHandled := map[string]bool{
		"/gnoi.file.File/Put":            true,
		"/gnoi.system.System/SetPackage": true,
	}

	for _, m := range defaultForwardableMethods {
		if m.Mode != ForwardToDPU {
			continue
		}
		if !unaryHandled[m.FullMethod] && !streamHandled[m.FullMethod] {
			t.Errorf("ForwardToDPU method %s (%s) has no forwarding handler — "+
				"add a case to UnaryInterceptor or forwardStream AND update this test",
				m.FullMethod, m.Description)
		}
	}
}

func startTestDPUServer(t *testing.T, addr string) (string, string) {
	t.Helper()
	certificate, err := testcert.NewCert()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS12,
	})))
	system.RegisterSystemServer(server, &testSystemServer{})
	go server.Serve(listener)
	t.Cleanup(server.Stop)

	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}

func TestDPUProxy_Close_ClosesCachedConnections(t *testing.T) {
	host, port := startTestDPUServer(t, "127.0.0.1:0")
	proxy := NewDPUProxy(nil)

	conn0, err := proxy.getConnection(context.Background(), "0", host, []string{port})
	if err != nil {
		t.Fatalf("getConnection(0) failed: %v", err)
	}
	conn1, err := proxy.getConnection(context.Background(), "1", host, []string{port})
	if err != nil {
		t.Fatalf("getConnection(1) failed: %v", err)
	}

	if err := proxy.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}

	if state := conn0.GetState(); state != connectivity.Shutdown {
		t.Errorf("conn0 state after Close() = %v, want Shutdown", state)
	}
	if state := conn1.GetState(); state != connectivity.Shutdown {
		t.Errorf("conn1 state after Close() = %v, want Shutdown", state)
	}

	proxy.connMu.RLock()
	connsLen, portsLen, ipsLen := len(proxy.conns), len(proxy.connPorts), len(proxy.connIPs)
	proxy.connMu.RUnlock()
	if connsLen != 0 || portsLen != 0 || ipsLen != 0 {
		t.Errorf("expected empty caches after Close(), got conns=%d ports=%d ips=%d", connsLen, portsLen, ipsLen)
	}

	// Second Close() must be idempotent.
	if err := proxy.Close(); err != nil {
		t.Errorf("second Close() returned error: %v", err)
	}
}

func TestDPUProxy_GetConnection_EvictsShutdownConnection(t *testing.T) {
	host, port := startTestDPUServer(t, "127.0.0.1:0")
	proxy := NewDPUProxy(nil)
	t.Cleanup(func() { _ = proxy.Close() })

	conn1, err := proxy.getConnection(context.Background(), "0", host, []string{port})
	if err != nil {
		t.Fatalf("initial getConnection() failed: %v", err)
	}

	// Simulate connection entering Shutdown state.
	if err := conn1.Close(); err != nil {
		t.Fatalf("conn1.Close() failed: %v", err)
	}

	conn2, err := proxy.getConnection(context.Background(), "0", host, []string{port})
	if err != nil {
		t.Fatalf("getConnection() after Shutdown failed: %v", err)
	}
	if conn2 == conn1 {
		t.Fatal("expected getConnection() to evict Shutdown connection and return a new one")
	}
	if state := conn2.GetState(); state == connectivity.Shutdown {
		t.Errorf("new connection should not be Shutdown, got %v", state)
	}
}

func TestDPUProxy_GetConnection_EvictsOnIPChange(t *testing.T) {
	host1, port1 := startTestDPUServer(t, "127.0.0.1:0")
	_, port2 := startTestDPUServer(t, "127.0.0.1:0")
	host2 := "localhost"
	proxy := NewDPUProxy(nil)
	t.Cleanup(func() { _ = proxy.Close() })

	conn1, err := proxy.getConnection(context.Background(), "0", host1, []string{port1})
	if err != nil {
		t.Fatalf("initial getConnection() failed: %v", err)
	}

	// DPU0 IP changes (e.g., after reconfiguration).
	conn2, err := proxy.getConnection(context.Background(), "0", host2, []string{port2})
	if err != nil {
		t.Fatalf("getConnection() after IP change failed: %v", err)
	}
	if conn2 == conn1 {
		t.Fatal("expected getConnection() to evict cached connection when IP changes")
	}
	if state := conn1.GetState(); state != connectivity.Shutdown {
		t.Errorf("old connection should be closed after eviction, got state %v", state)
	}
	if gotPort := proxy.getCachedPort("0"); gotPort != port2 {
		t.Errorf("getCachedPort(0) = %q, want %q", gotPort, port2)
	}
}

func TestDPUProxy_GetConnection_RespectsCanceledContext(t *testing.T) {
	host, port := startTestDPUServer(t, "127.0.0.1:0")
	proxy := NewDPUProxy(nil)
	t.Cleanup(func() { _ = proxy.Close() })

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	conn, err := proxy.getConnection(ctx, "0", host, []string{port})
	if err == nil {
		t.Fatal("expected error for canceled context, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled error, got: %v", err)
	}
	if conn != nil {
		t.Errorf("expected nil conn on canceled context, got %v", conn)
	}
}

func TestDPUProxy_GetCachedPort_ConcurrentAccess(t *testing.T) {
	host, port := startTestDPUServer(t, "127.0.0.1:0")
	proxy := NewDPUProxy(nil)
	t.Cleanup(func() { _ = proxy.Close() })

	if _, err := proxy.getConnection(context.Background(), "0", host, []string{port}); err != nil {
		t.Fatalf("warm-up getConnection(0) failed: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = proxy.getCachedPort("0")
				}
			}
		}()
	}

	for i := 1; i <= 8; i++ {
		if _, err := proxy.getConnection(context.Background(), fmt.Sprintf("%d", i), host, []string{port}); err != nil {
			t.Errorf("getConnection(%d) failed: %v", i, err)
		}
	}

	close(stop)
	wg.Wait()
}
