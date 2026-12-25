module github.com/littlewolf9527/xsight/node

go 1.26.0

toolchain go1.26.12

require (
	github.com/cilium/ebpf v0.22.0
	github.com/gopacket/gopacket v1.7.2
	github.com/littlewolf9527/xsight/shared v0.0.0
	github.com/netsampler/goflow2/v2 v2.2.7
	google.golang.org/grpc v1.83.2
	google.golang.org/protobuf v1.36.11
	gopkg.in/yaml.v3 v3.0.1
)

replace github.com/littlewolf9527/xsight/shared => ../shared

require (
	github.com/libp2p/go-reuseport v0.4.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
)

tool github.com/cilium/ebpf/cmd/bpf2go
