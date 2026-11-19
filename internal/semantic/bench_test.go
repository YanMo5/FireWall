package semantic_test

import (
	"testing"

	"github.com/crossguard/crossguard/internal/compiler"
	"github.com/crossguard/crossguard/internal/engines/nftmodel"
	"github.com/crossguard/crossguard/internal/engines/wfpmodel"
	"github.com/crossguard/crossguard/internal/platform"
	"github.com/crossguard/crossguard/internal/semantic"
)

// These benchmarks are the control-plane half of the performance plan (see
// docs/test-plan.md, TC-PERF-004). They deliberately measure compilation and
// the L3 preflight, i.e. what an operator waits for before a policy may be
// published. They say nothing about datapath PPS/throughput/latency, which can
// only be measured on real hosts with real traffic.

func loadFixtureBench(b *testing.B) semantic.Fixture {
	b.Helper()
	fx, err := semantic.Load(fixturePath)
	if err != nil {
		b.Fatalf("load fixture: %v", err)
	}
	return fx
}

// BenchmarkCompileBothTargets measures one policy compiled for both targets,
// which is the unit of work behind `crossguard validate`/`preflight`.
func BenchmarkCompileBothTargets(b *testing.B) {
	fx := loadFixtureBench(b)
	p := fx.Cases[0].Policy
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := compiler.Compile(platform.TargetLinux, p); err != nil {
			b.Fatalf("linux compile: %v", err)
		}
		if _, err := compiler.Compile(platform.TargetWindows, p); err != nil {
			b.Fatalf("windows compile: %v", err)
		}
	}
}

// BenchmarkContractCompare measures the full G3 contract (compile both targets,
// evaluate every fixture packet with both models) on the checked-in fixture.
func BenchmarkContractCompare(b *testing.B) {
	fx := loadFixtureBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := fx.Compare(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
		if err != nil {
			b.Fatalf("compare: %v", err)
		}
		if !rep.OK() {
			b.Fatalf("contract failed during benchmark: %v", rep.Failures)
		}
	}
}

// BenchmarkMatrix measures the differential sampling preflight, whose cost grows
// with the number of rules and with the port/CIDR boundaries they declare.
func BenchmarkMatrix(b *testing.B) {
	fx := loadFixtureBench(b)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := fx.Matrix(compiler.Compile, nftmodel.Evaluator{}, wfpmodel.Evaluator{})
		if err != nil {
			b.Fatalf("matrix: %v", err)
		}
		if !rep.OK() {
			b.Fatalf("matrix failed during benchmark: %v", rep.Failures)
		}
	}
}
