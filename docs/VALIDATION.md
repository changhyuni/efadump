# 검증 기록과 재현 방법

## 2026년 12월 18일 · v0.4.0 · Linux amd64

| 확인 항목 | 검증 결과 |
|---|---|
| 필터와 파일 읽기 | Go 테스트 25개와 퍼즈 테스트의 기본 입력 통과. 별도 7초 퍼즈 실행, 잘못된 블록·필드와 잘린 입력, 두 바이트 순서, 여러 섹션, stdin과 조기 종료 확인 |
| 네이티브 도구 | TShark 4.4.19에서 6건 중 WRITE 2건을 저장한 뒤 editcap으로 pcap 변환. 재시도 1건을 efadump로 다시 써서 TShark와 Lua로 `rc=-11` 확인 |
| Wireshark extcap | 일반 사용자로 인터페이스 2개 탐색, 데모 6건 수집과 필드 값 비교 통과. 이 환경에서는 실제 네트워크 장치 열거 권한이 제한됨 |
| 등록과 파일 순환 | 합성 드라이버 등록·해제 한 쌍 3,698,000 ns. 파일 교체 거부, 기존 파일 보호, 크기 링, 기록 시각에 따른 분할과 최대 파일 수 확인 |
| 로컬 통신 | libfabric sockets에서 데이터 일치와 이벤트 9건, 별도 등록 워크로드 9회 확인. 실제 EFA 하드웨어에서 수집한 결과는 없음 |
| 배포 | `make dist`의 SHA-256과 압축 해제 후 두 예제 재생, `make install` 임시 경로 설치, mandoc와 actionlint 검사 |

실제 EFA 라이브 프로브 부착, 커널 verifier, 장시간 고부하에서의 오버헤드는 검증하지 않았다. 아래 자료는 초기 버전의 검증 이력이다.

## 2026년 12월 17일 · v0.3.0 · Linux amd64

## 확인한 동작

| 항목 | 환경 또는 입력 | 결과 |
|---|---|---|
| 빌드 | Go 1.24.11, cilium/ebpf 0.19.0, x/sys 0.31.0, Clang 19.1.7 BPF backend, libbpf 1.5.0 헤더 | 정적 Go CLI, BTF 및 BTF.ext가 포함된 eBPF ELF 생성 |
| Go 테스트 | 샘플 입력, 잘못된 PID, 짧은 이벤트, 오류 필터, 원본 키와 주소 제거, 포트 카운터 리셋 | 14개 Go 테스트 통과. 별도 BTF를 지정해 재배치 검사 포함 |
| ELF와 매핑 | 테스트 DSO에서 로컬 심볼을 분리하고 strip한 뒤 재검사 | 심볼 0개 확인, 일치하는 debug 파일로 1개 복구, 불일치하는 build ID와 inode 거부 |
| CO-RE | cilium/ebpf v0.19.0의 x86-64 vmlinux BTF 테스트 파일 | 프로그램 4개에서 커널 필드 재배치 9건 계산 및 적용. 실제 커널 verifier는 미실행 |
| C 테스트 | metadata.c와 handlers.c | IOV 합산·오버플로·DMA-BUF, PID 필터, ERR_PTR, 중첩 제거, 등록·해제 연결, 링 버퍼 실패 처리 통과. helper는 테스트 대역 사용 |
| 정적 검토 | go vet, go mod verify, Go race detector | 통과. 라이브 프로브 구간은 실행되지 않음 |
| ABI | libfabric 2.1.0 및 2.5.1 헤더 | 사용한 구조체 오프셋과 상수를 정적 검사 |
| 실제 libfabric 통신 | Debian 사용자 공간의 libfabric.so.1, sockets provider, loopback | MR 64 B, RECV 64 B, SEND 16 B, WRITE 48 B, READ 32 B, CQ 4건. 읽고 쓴 데이터 일치 |
| 실제 등록 반복 | sockets provider, fi_mr_regattr | 65,536 B → 1,048,576 B → 4,194,304 B 순서를 3회 확인. 총 등록 9회, close 9회 성공 |

`demo`는 출력 형식 예시다. 저장소 루트에서 `make test smoke`를 실행하면 로컬 실험을 재현할 수 있다. libfabric의 원래 로그는 저장하지 않는다.

## Wireshark 검증

| 항목 | 재현 조건 | 확인한 결과 |
|---|---|---|
| 네이티브 필터 | TShark 4.4.19, Lua 5.4.7 | 합성 데모와 실제 sockets 기록에서 14개 필터 조건 통과 |
| 네이티브 extcap | 임시 개인 폴더에 설치한 뒤 TShark로 장치 목록 확인, efadump-demo 캡처 | 두 인터페이스를 발견하고 합성 이벤트 6건을 기록했다. 순서와 반환값이 일치했고 임시 설치도 제거했다 |
| 기본 해석 | Wireshark 4.6 계열 WebAssembly 엔진, Lua 추가 없이 데모 열기 | JSON 6건, WRITE 2건, RETRY 1건, malformed 0건 |
| 전용 필드 | 같은 엔진에 `wireshark/efadump.lua` 로드 | PID 4242는 6건, 1 MiB 이상 5건, CUDA 1건, MR 임시 태그 2건, 재시도 코드 -11은 1건 |
| 실측 예제 | libfabric sockets 테스트를 hook에서 pcapng로 변환 | 9건 중 48 B WRITE 1건, CQ 4건. Lua 오류와 malformed 모두 0건. 훅의 초 단위 시각 때문에 같은 초에 발생한 호출 간격은 알 수 없음 |
| extcap | Linux 임시 FIFO와 임시 HOME | 인터페이스·링크 타입·설정 조회, 데모 스트림 바이트 일치, 일반 파일 거부, 설치와 제거 확인 |
| 파일 처리 | Go 단위 테스트 | JSONL 왕복, 잘못된 입력 차단, 새 파일 권한, 덮어쓰기 방지 |

이 테스트 환경에서는 물리 NIC 목록을 읽는 `getifaddrs` 호출이 제한됐다. TShark가 출력한 extcap 목록과 데모 캡처 결과는 별도로 확인했다.

TShark와 Lua가 설치된 Linux x86-64에서 일반 사용자로 `make test-wireshark test-extcap`을 실행하면 위 두 가지 네이티브 검사를 재현할 수 있다.

WebAssembly로 기본 해석 8개와 Lua 해석 11개 조건을 두 파일에서 검사한다. 아래 명령은 Node.js가 있는 개발 환경에서 실행한다. CLI와 플러그인을 사용하는 데는 Node.js가 필요 없다.

```bash
(
  set -e
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  npm install --prefix "$tmp" --ignore-scripts --no-audit --no-fund @goodtools/wiregasm@2.1.0
  NODE_PATH="$tmp/node_modules" node tests/wireshark-wasm.cjs
)
```

[GitHub Actions 실행 기록](https://github.com/changhyuni/efadump/actions/runs/50075756703)에서 커밋 `99fd773`의 두 작업이 모두 통과했다. `build`는 컴파일, Go·C 테스트, race 검사, TShark 필터와 데모 캡처를 검증했다. `libfabric`은 Debian 환경에서 sockets loopback과 MR 등록 테스트를 실행했다.

Wireshark 데스크톱 GUI에서 실제 EFA 추적을 시작하는 전체 과정은 아직 검증 전이다.

## 아직 확인하지 못한 동작

빌드 환경은 EFA 장치와 /sys/kernel/btf/vmlinux가 없고 BPF를 로드할 권한도 없었다. EFA를 지정한 워크로드는 fi_getinfo에서 -61로 종료했다. 실제 EFA 장착 노드에서 확인할 항목은 다음과 같다.

1. kprobe 및 uprobe.multi의 verifier 통과와 attach 성공, 현장 EFA 드라이버의 함수 시그니처.
2. EC2에서 MR 등록·해제 대응과 DMA-BUF, FI_HMEM_CUDA 경로. 이 빌드에서 직접 실행한 버퍼는 시스템 메모리다.
3. 두 노드 사이에 실제 RDMA를 사용하는 워크로드의 반환값 및 CQ 관측. 포트의 RDMA·재전송 카운터 변화와 별도로 비교한다.
4. NCCL 처리량, 지연시간 및 이벤트 유실률에 대한 영향. EKS 노드의 PID·마운트 네임스페이스와 보안 정책도 함께 확인한다.

## 첫 현장 실험

[한국어 가이드](../README.ko.md)의 단일 노드 실험을 먼저 수행한다. 두 번째 단계에서는 이미 동작하는 2노드 테스트 잡에서 다음 조건을 고정한다.

| 고정 항목 | 기록할 값 |
|---|---|
| 환경 | 인스턴스 타입, AMI, uname -r, EFA 드라이버 버전, libfabric·aws-ofi-nccl 버전, 컨테이너 이미지 digest |
| 부하 | 같은 GPU 수·rank 배치·메시지 크기·워밍업·반복 횟수 |
| 비교 | 기본 실행, driver만, both 또는 hook을 각각 별도 실행. 각 조건을 3회 이상 반복해 처리량 중앙값 비교 |
| 판단 | 재시도 비율, 등록 횟수와 함수 시간, ring_dropped 등 수집 오류, 같은 구간의 포트 카운터 증가량 |

통신 경로와 provider 선택은 워크로드 시작 로그로 별도 확인한다. libfabric은 RMA를 소프트웨어로 처리할 수 있고 GPU가 직접 시작하는 작업도 있다. WRITE 호출과 하드웨어 완료 카운터의 건수 또는 바이트가 일치해야 한다고 가정하지 않는다. 재시도와 재전송도 각각 API와 포트에서 본 서로 다른 현상이다.

## 선행 도구와 기술 근거

- [libfabric fi_hook(7)](https://ofiwg.github.io/libfabric/main/man/fi_hook.7.html)에서 trace, profile, monitor의 역할을 확인할 수 있다. [hook_trace.c](https://github.com/ofiwg/libfabric/blob/v2.1.0/prov/hook/trace/src/hook_trace.c)는 파서에서 허용한 행의 기준이다.
- [EFA provider의 LTTng 가이드](https://github.com/ofiwg/libfabric/blob/v2.5.1/prov/efa/docs/lttng.md)와 [tracepoint 정의](https://sources.debian.org/src/libfabric/2.1.0-1.1/prov/efa/src/efa_tp_def.h/)에는 지원 빌드에서 쓰는 send, write, post 등의 이벤트가 있다. 이 버전에서는 LTTng를 직접 소비하지 않는다.
- [EFA 드라이버의 MR 구현](https://codebrowser.dev/linux/linux/drivers/infiniband/hw/efa/efa_verbs.c.html), [libfabric MR 구조](https://github.com/ofiwg/libfabric/blob/v2.5.1/include/rdma/fi_domain.h), [EFA RDM RMA 구현](https://github.com/ofiwg/libfabric/blob/v2.5.1/prov/efa/src/rdm/efa_rdm_rma.c)을 기준으로 함수와 인자 위치를 정했다.
- [fi_mr(3)](https://ofiwg.github.io/libfabric/main/man/fi_mr.3.html), [fi_rma(3)](https://ofiwg.github.io/libfabric/main/man/fi_rma.3.html)와 [fi_efa(7)](https://ofiwg.github.io/libfabric/main/man/fi_efa.7.html)은 메모리 종류, 완료, 에뮬레이션을 해석할 때 참고한다.
- AWS의 [EFA 모니터링 문서](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-working-monitor.html)와 [EFA 및 NCCL 시작 안내](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/efa-start-nccl.html)는 포트 카운터와 노드 환경 점검에 사용한다. [aws-ofi-nccl의 GIN 안내](https://github.com/aws/aws-ofi-nccl/blob/master/doc/gin-getting-started.md)는 CPU 경로를 지나지 않는 경우를 설명한다.
- [APerf](https://github.com/aws/aperf)와 [Network Flow Monitor Agent](https://github.com/aws/network-flow-monitor-agent/releases)는 노드와 Pod의 지표를 살펴볼 때 함께 사용할 수 있다. 이 프로젝트의 목적은 한 프로세스의 함수 반환과 메모리 등록을 짧은 시간 동안 대조하는 것이다.

- [Wireshark Exported PDU](https://wiki.wireshark.org/Protocols/exported_pdu), [extcap 인터페이스](https://www.wireshark.org/docs/wsdg_html_chunked/ChCaptureExtcap.html), [Wiregasm 검증 엔진](https://www.npmjs.com/package/@goodtools/wiregasm)을 참고했다.
