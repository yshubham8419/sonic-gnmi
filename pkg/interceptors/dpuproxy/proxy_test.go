package dpuproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"testing"

	system "github.com/openconfig/gnoi/system"
	testcert "github.com/sonic-net/sonic-gnmi/testdata/tls"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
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

func TestDPUProxyUnaryInterceptor_ConcurrentMultiDPU(t *testing.T) {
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

	const numDPUs = 32
	stateData := make(map[string]map[string]string, numDPUs)
	configData := make(map[string]map[string]string, numDPUs)
	for i := 0; i < numDPUs; i++ {
		stateData[fmt.Sprintf("CHASSIS_MIDPLANE_TABLE|DPU%d", i)] = map[string]string{
			"ip_address": host,
			"access":     "True",
		}
		configData[fmt.Sprintf("DPU|dpu%d", i)] = map[string]string{
			"gnmi_port": port,
		}
	}

	resolver := NewDPUResolver(
		&mockRedisClient{data: stateData},
		&mockRedisClient{data: configData},
	)
	proxy := NewDPUProxy(resolver)
	t.Cleanup(func() {
		proxy.connMu.Lock()
		for _, c := range proxy.conns {
			_ = c.Close()
		}
		proxy.connMu.Unlock()
	})

	unary := proxy.UnaryInterceptor()
	info := &grpc.UnaryServerInfo{FullMethod: "/gnoi.system.System/Time"}
	noopHandler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return nil, status.Error(codes.Internal, "should have been forwarded")
	}

	ctxForDPU := func(idx int) context.Context {
		md := metadata.New(map[string]string{
			MetadataKeyTargetType:  "dpu",
			MetadataKeyTargetIndex: fmt.Sprintf("%d", idx),
		})
		return metadata.NewIncomingContext(context.Background(), md)
	}

	// Warm DPU0 so subsequent DPU0 calls hit the fast cached path and read connPorts.
	if _, err := unary(ctxForDPU(0), &system.TimeRequest{}, info, noopHandler); err != nil {
		t.Fatalf("warm-up DPU0 call failed: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Launch multiple concurrent readers continuously forwarding to DPU0 (reads p.connPorts["0"] at line 531).
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if _, err := unary(ctxForDPU(0), &system.TimeRequest{}, info, noopHandler); err != nil {
						t.Errorf("DPU0 forward failed: %v", err)
						return
					}
				}
			}
		}()
	}

	// Sequentially connect new DPUs (DPU1..DPU31) so writers don't starve readers on RWMutex,
	// allowing in-flight readers at line 531 to overlap with p.connPorts[i] = port at line 235.
	for i := 1; i < numDPUs; i++ {
		if _, err := unary(ctxForDPU(i), &system.TimeRequest{}, info, noopHandler); err != nil {
			t.Errorf("DPU%d forward failed: %v", i, err)
		}
	}

	close(stop)
	wg.Wait()
}
