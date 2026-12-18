<p align="center">
  <img src="docs/assets/efadump.png" alt="efadump 로고" width="148">
</p>
<h1 align="center">efadump</h1>
<p align="center"><strong>AWS EFA를 쓰는 프로세스의 메모리 등록과 통신 요청을 Wireshark에서 추적합니다.</strong></p>
<p align="center">
  <a href="https://github.com/changhyuni/efadump/actions/workflows/ci.yml"><img src="https://github.com/changhyuni/efadump/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
</p>

[English](README.md) · [명령어와 예제](docs/USAGE.ko.md) · [기여 방법](CONTRIBUTING.md) · [PR과 릴리스 관리](docs/RELEASING.md) · [변경 이력](CHANGELOG.md)

Linux x86-64에서 **한 프로세스가 EFA에 메모리를 등록하고 통신을 요청하는 과정**을 보여 주는 실험용 CLI다. Go와 cilium/ebpf가 C로 작성한 CO-RE 프로브를 로드한다. 프로세스 재시작이 가능한 경우에는 libfabric의 표준 trace hook도 읽을 수 있다.

가장 먼저 확인할 질문은 “이 rank가 WRITE를 다시 시도하는 동안 새 MR을 얼마나 자주 등록했나?”다. 드라이버의 등록, libfabric의 요청, CQ의 완료, 포트 카운터는 각각 따로 관찰한다. **SRD 패킷, 전체 하드웨어 Work Request, 원격 데이터 도착 시각은 이 버전에서 관측할 수 없다.**

**실험 버전 v0.4.0** · 실제 EFA 장비에서의 라이브 추적은 아직 검증 전이다. 로컬 libfabric 통신과 Wireshark 파일 해석은 [검증 기록](docs/VALIDATION.md)에서 확인할 수 있다.

## tcpdump처럼 저장하고 다시 읽기

5장의 빌드를 마쳤거나 배포 압축 파일을 풀었다면 아래 명령을 바로 실행한다.

```bash
./bin/efadump -i demo -w job.pcapng
./bin/efadump -r job.pcapng -ttt -q 'write'
./bin/efadump -r job.pcapng --count 'write and bytes >= 1MiB and retry'
./bin/efadump -r job.pcapng --mr-summary 'driver and mr'
```

데모에서 1 MiB WRITE 2건 중 재시도 가능한 반환은 1건이다. 메모리 등록과 해제 사이의 간격은 3.698ms다. [한글 사용 가이드](docs/USAGE.ko.md)에 필터 조합과 `-C -G -W` 파일 순환, 여러 파일 재생, MR 통계 읽는 법을 정리했다. 개인 설치는 `make install PREFIX="$HOME/.local"`, 매뉴얼은 `man efadump`로 확인한다.

## 30초 만에 Wireshark로 보기

1. [efadump-demo.pcapng](examples/efadump-demo.pcapng)를 GitHub의 **Download raw file**로 내려받아 Wireshark의 **파일 → 열기**로 연다. 추가 설치 없이 6건이 보인다. Info 열에서 작업명, 크기와 결과를 읽고 하단의 JSON 트리를 펼친다.
2. 표시 필터에 `json.value.string == "WRITE"`를 넣는다. 1 MiB 요청 2건 중 첫 호출은 `-11`, 다음 호출은 `accepted`다. 재시도 가능한 반환만 보려면 `frame.comment contains "RETRY"`를 입력한다.
3. [sockets-loopback.pcapng](examples/sockets-loopback.pcapng)를 열면 실제 로컬 통신 9건을 볼 수 있다. `json.value.string == "CQ"`는 완료 큐 항목 4개를 찾는다. 이 예제는 libfabric sockets 환경에서 만들었다.

**Wireshark의 Length 열은 이벤트 레코드 길이다.** 요청 길이는 Info 열, JSON의 `bytes` 또는 Lua 필드 `efadump.bytes`에서 확인한다. 표준 [Exported PDU](https://wiki.wireshark.org/Protocols/exported_pdu) 링크 타입 252에 이벤트를 담았다. 패킷 하나와 이벤트 하나는 대응하지 않는다.

### 파일로 저장하거나 바로 스트리밍하기

소스에서 시작하면 5장의 빌드 절차를 먼저 따른다. 이후 명령은 저장소 루트에서 실행한다.

```bash
./bin/efadump demo --errors -w retries.pcapng
./bin/efadump demo --json | ./bin/efadump convert -w converted.pcapng
./bin/efadump demo -w - | wireshark -k -i -
```

`demo`, `hook`, `trace`, `convert`에서 `-w 경로`를 쓰면 새 파일을 권한 0600으로 생성한다. 기존 파일은 덮어쓰지 않는다. 오류 시 헤더나 일부 행이 남을 수 있어 종료 코드도 확인한다. `-w -`는 stdout으로 바이너리만 보낸다. `convert`는 efadump 이벤트 JSONL을 읽고 알 수 없는 필드는 거부한다.

EFA 테스트 노드가 GUI 없이 운영되는 경우 아래처럼 실행한다. 먼저 3장의 `doctor`로 실제 호스트 PID를 확인하고, provider 함수 심볼이 없으면 `--layer driver`를 선택한다. 일반 사용자 셸에서 만든 결과만 승인된 경로로 분석 PC에 옮긴다.

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
(
  umask 077
  set -o noclobber
  sudo ./bin/efadump trace --pid "$PID" --layer both --duration 5s -w - > rank.pcapng
)
```

같은 호스트에 GUI가 있으면 마지막 명령의 `> rank.pcapng` 부분을 `| wireshark -k -i -`로 바꾼다. Wireshark는 일반 사용자 권한으로 실행한다.

### 선택 설치로 필드와 캡처 메뉴 추가하기

Linux x86-64에서는 일반 계정으로 `bash scripts/install-wireshark.sh`를 실행한 뒤 Wireshark를 다시 연다. 설치한 버전을 제거하려면 같은 디렉터리에서 `bash scripts/install-wireshark.sh uninstall`을 실행한다. 다른 버전의 기존 파일은 덮어쓰지 않는다.

- **전용 필드**가 필요하면 Lua를 지원하는 Wireshark에서 [efadump.lua](wireshark/efadump.lua)만 개인 Lua 플러그인 폴더에 복사해도 된다. Windows나 macOS에서도 **About Wireshark → Folders**에서 경로를 확인한다. 상세 트리에서 원하는 필드를 우클릭해 **Apply as Column**을 선택한다.
- **캡처 메뉴**는 실행 파일이 있을 때 Linux x86-64용 extcap도 함께 설치한다. Demo는 합성 이벤트를 재생한다. Live는 톱니바퀴에서 호스트 PID와 계층, 시간을 지정한다. 이미 BPF 권한을 갖춘 환경에서만 동작한다. 누락 카운터와 진단 메시지가 필요하면 CLI 파이프를 사용한다.
- 개인 설치 위치가 다르면 설치 전 `WS_PLUGIN_DIR`와 `WS_EXTCAP_DIR`를 지정한다.

| Lua 표시 필터 | 합성 예제에서 보이는 내용 |
|---|---|
| `efadump.op == "WRITE" && efadump.rc == -11` | 재시도 가능한 WRITE 1건 |
| `efadump.bytes >= 1048576` | 길이가 1 MiB 이상인 이벤트 5건 |
| `efadump.mr == "m18e70"` | 동일한 임시 태그의 등록과 해제 2건 |
| `efadump.hmem == "CUDA"` | CUDA 인터페이스를 선언한 메모리 등록 1건 |

## 1. EFA 없이 바로 실행하기

처음 빌드할 때는 [소스에서 빌드](#5-소스에서-빌드)를 따라 진행한 뒤 저장소 루트에서 실행한다. Go로 만든 정적 실행 파일 안에 BPF 오브젝트가 들어 있다. 데모에는 root 권한이나 libfabric이 필요 없다.

```bash
./bin/efadump demo
./bin/efadump demo --errors --json
./bin/efadump doctor
```

`demo`의 모든 행은 합성 데이터다. 텍스트에는 DEMO, JSON에는 `synthetic=true`가 붙는다. 다음은 출력 일부다.

```text
DEMO 12:00:00.000102Z driver efa        4242/4245   MR_DMABUF    8388608 B  ok call=72.00us remote=RW dmabuf mr=m18e70
DEMO 12:00:00.000121Z ofi    efa        4242/4245   MR           8388608 B  ok call=103.00us remote=RW hmem=CUDA dmabuf
DEMO 12:00:00.000304Z ofi    efa        4242/4245   WRITE        1048576 B  retry rc=-11 call=3.10us
DEMO 12:00:00.000325Z ofi    efa        4242/4245   WRITE        1048576 B  accepted call=2.40us
```

같은 크기의 두 요청이 연이어 찍혀도 동일 작업이라는 보장은 없다. `call`은 함수 진입부터 반환까지 걸린 시간이다. `accepted`는 libfabric이 요청을 받아들였다는 의미다. 완료 시점은 CQ에서 별도로 관찰한다.

### 실제 로컬 통신으로 확인하기

로컬 테스트용 C 프로그램에는 glibc 2.34 이상과 `libfabric.so.1`이 필요하다. sockets provider와 trace hook이 포함된 환경에서 Bash, GNU timeout, Python 3으로 실행한다. 선택한 라이브러리는 `ldd ./bin/loopback`으로 확인할 수 있다.

```bash
make smoke
```

첫 실험은 로컬 sockets provider에서 자기 자신에게 SEND·WRITE·READ를 수행하고 수신 데이터와 CQ를 확인한다. 두 번째 실험은 같은 호스트 버퍼를 세 가지 크기로 9회 등록하고 해제한다. 각각의 출력과 통과 기준은 [검증 기록](docs/VALIDATION.md)에 있다.

## 2. 상황별 명령 선택

| 궁금한 점 | 명령 | 필요한 환경 |
|---|---|---|
| 실행 중인 rank에서 등록과 해제가 반복되는가 | `trace --pid N` | 호스트 PID, Linux x86-64, BTF, EFA 드라이버, kprobe와 attach cookie 지원. 통상 5.15 이상 |
| 그 PID가 요청한 READ·WRITE의 크기와 반환값은 무엇인가 | `trace --pid N --layer both` | 위 조건과 uprobe.multi 지원, 통상 6.6 이상. 지원되는 EFA provider 함수 심볼 필요 |
| EFA provider 함수 호출만 보고 싶다 | `trace --pid N --layer ofi` | BTF, uprobe.multi, 해당 프로세스에 매핑된 라이브러리와 심볼 |
| 심볼이 제거된 빌드에서 재실행할 수 있다 | `hook --provider efa` | trace hook이 포함된 libfabric, 대상 실행 시 환경 변수 설정 |
| 같은 시간에 재전송이나 RDMA 오류가 늘었는가 | `counters --device DEVICE` | 해당 포트의 sysfs 읽기 권한. 포트 전체 집계 |
| 사전 점검이 필요한가 | `doctor --pid N` | 장치, BTF, 커널 심볼 및 라이브러리의 가시성 확인. 실제 attach는 하지 않음 |

라이브 프로브는 관리 권한이 있는 테스트 노드에서 짧게 사용한다. 배포판 커널의 백포트, lockdown 정책, BTF, 드라이버와 provider 빌드가 지원 범위를 결정한다. EKS는 노드에서 보이는 **호스트 PID**를 사용한다. 컨테이너의 PID 1, 전체 노드의 모든 프로세스, 모든 rank를 자동 추적하지 않는다.

## 3. EFA 노드 한 대에서 첫 실험

AWS EFA 소프트웨어가 설정된 노드에서 실행한다. 테스트 프로그램은 자신의 시스템 메모리만 등록한다. 원격 피어나 GPU가 필요 없고 데이터 전송은 하지 않는다. 이 경로는 이번 빌드 환경에서 실기 검증하지 못했다.

```bash
fi_info -p efa -t FI_EP_RDM
ldd ./bin/mr-workload | grep libfabric
./bin/efadump doctor
```

**터미널 A**에서 일반 사용자로 워크로드를 시작한다. domain을 연 뒤 출력되는 PID를 확인한다. 30초 후부터 64 KiB, 1 MiB, 4 MiB를 순서대로 세 번씩 등록하고 닫는다.

```bash
FI_PROVIDER=efa ./bin/mr-workload efa 30
```

**터미널 B**에서 아래 12345를 실제 PID로 바꾸고 30초 안에 실행한다. sudo 사용 전 이 디렉터리와 바이너리의 출처, 권한을 확인한다.

```bash
PID=12345
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump trace --pid "$PID" --layer driver --duration 40s
```

`MR_REG` 또는 `MR_DMABUF`의 성공 여부와 같은 `mr`을 가진 `MR_DEREG`를 본다. 애플리케이션은 9회 등록하지만 provider 캐시, 내부 버퍼 및 추적 시작 시점에 따라 드라이버 건수는 달라질 수 있다. 매칭하지 못한 해제는 길이와 ID가 비어 있다. 누락 가능성이 있는 상태에서 짝이 없는 등록을 메모리 누수로 단정하지 않는다.

### 실행 중인 EFA 워크로드의 요청과 반환값

`doctor`가 실제 provider 함수를 출력할 때만 해당 경로를 사용한다. 첫 실험은 이미 워밍업을 마친 단일 rank에서 짧게 진행한다. uprobe는 호출 빈도가 높은 경로에 영향을 줄 수 있다.

```bash
sudo ./bin/efadump trace --pid "$PID" --layer both --duration 3s --json
sudo ./bin/efadump trace --pid "$PID" --layer ofi --duration 3s --errors
```

`--lib`는 대상에 매핑된 libfabric 또는 EFA provider와 장치 번호 및 inode가 같아야 한다. 분리된 debug 파일은 `--symbols /path/to/libfabric.so.debug`로 지정한다. GNU build ID가 다르면 거부한다. 여러 이미지가 있으면 `--lib`로 하나를 고른다. 심볼이 하나도 없으면 임의의 오프셋을 추측하지 않고 종료한다. 일부만 존재할 때는 시작 로그에 나타난 함수만 관측한다. `driver` 모드에는 사용자 공간 심볼이 필요 없다.

### 심볼 없이 hook 사용하기

원본 trace에는 가상 주소와 키가 포함될 수 있다. **원본을 파일, 중앙 로그, tee로 보내지 않는다.** 아래 예시는 표준 오류만 파이프로 연결하고 일반 표준 출력은 터미널에 남긴다. 파서가 관련 없는 표준 오류도 버리므로, 대상 종료 코드와 평소 진단 로그를 별도 실행에서 확인한다. `FI_HOOK`을 켜면 비용과 동작 경로가 달라질 수 있다.

```bash
(
  set -o pipefail
  exec 3>&1
  env -u FI_LOG_LOCATION -u FI_LOG_SUBSYS FI_PROVIDER=efa FI_HOOK=trace \
    FI_LOG_LEVEL=trace FI_LOG_PROV=efa ./bin/mr-workload efa 0 2>&1 1>&3 \
    | ./bin/efadump hook --provider efa
)
```

`hook`은 표준 텍스트 형식의 MR, 메시지, RMA, CQ, CQ 오류를 선별한다. `--pid`는 로그에 찍힌 PID를 뜻한다. 기본 provider는 efa다. efa-direct 등은 실제 로그의 이름과 일치시킨다. 일반 요청의 실패는 원본 hook에서 빠질 수 있다. 재시도 분석에는 `--layer ofi`의 반환값을 사용한다.

### 포트 카운터와 함께 보기

`doctor`에 나온 장치와 포트를 지정한다. 아래 이름은 예시다.

```bash
./bin/efadump counters --device rdmap0s31 --port 1 --interval 1s --samples 10 --json
```

처음 한 번 기준값을 읽은 후 각 구간 증가량을 반환한다. 감소한 카운터는 reset으로 표시한다. 기기에 없는 항목은 생략한다. `rdma_write_wrs`, `rdma_write_wr_err`, `retrans_pkts` 등은 해당 포트 전체를 포함한다. 특정 PID의 트래픽으로 귀속할 수 없다. 다중 레일에서는 실제 사용 포트를 각각 확인한다.

## 4. 필드와 해석 한계

| 필드 | 해석 |
|---|---|
| `source` | driver는 커널 등록·해제 반환, ofi는 EFA 계열 provider 함수 반환, hook은 libfabric 로그에서 읽은 행 |
| `bytes` | 등록 범위 또는 로컬 IOV 요청 길이. RECV는 버퍼 용량일 수 있다. `?`는 길이 미확인 |
| `rc`, `call_ns` | eBPF가 관찰한 함수 반환 코드와 소요 시간. Linux의 -11은 재시도 후보. 네트워크 왕복 시간은 별도 측정 필요 |
| `remote` | 해당 계층이 요청한 원격 읽기·쓰기 플래그만 표시. 실제 원격 접근이나 키 전달을 증명하지 않는다 |
| `hmem`, `dmabuf` | libfabric에 선언된 HMEM 인터페이스와 DMA-BUF 경로. CUDA만으로 물리 VRAM 상주나 GPUDirect 사용을 확정할 수 없다 |
| `mr` | 드라이버 등록 반환 시각을 이용한 세션 내 임시 태그. 실제 rkey와 무관하며 등록 및 해제에만 붙는다 |
| `CQ`, `CQ_ERR` | hook에서 읽은 독립된 완료·오류 항목. 특정 요청과 자동 연결하지 않는다 |
| `incomplete` | 메타데이터 읽기 실패, IOV 8개 초과, 길이 오버플로 또는 hook의 DMA-BUF 길이 불확실성 |
| `time` | UTC. eBPF는 단조 시각을 시작 시 벽시계에 맞추며 hook은 로거의 초 단위 시각을 보존한다 |

- `--json`은 JSON Lines를 stdout에 쓴다. attach 내역과 요약은 stderr로 나간다. `--min-bytes`는 길이 미상과 작은 성공 행을 숨기고 실패 및 재시도는 남긴다. `--errors`도 출력 필터이므로 프로브 비용을 줄이지 않는다.
- `ring_dropped`, `map_failures`, `orphan_exits`, `bad_metadata`, `stale_calls`를 확인한다. 0이어도 심볼 누락, 커널의 kretprobe 누락, 추적 구간 밖 이벤트는 검출하지 못할 수 있다.
- 커널의 kprobe는 전역 함수에 설치하며 BPF 안에서 대상 TGID만 남긴다. 사용자 공간은 PID를 지정한 uprobe.multi를 쓴다. 같은 스레드에서 같은 종류의 중첩 호출은 가장 바깥쪽만 출력한다. 재진입도 합쳐질 수 있다.
- CO-RE가 보정하는 대상은 커널 레지스터 구조다. 사용자 공간은 x86-64 libfabric ABI와 명시한 함수명에 의존한다. 인라인·LTO·버전 차이, 별도 플러그인, GPU가 CPU 없이 시작한 전송, 공유 메모리 경로를 고려한다.
- eBPF는 요청 메타데이터만 읽고 페이로드, 원본 rkey, 실제 버퍼 VA를 이벤트로 내보내지 않는다. 등록·해제 연결에 쓰는 커널 객체 식별자는 메모리 안의 임시 맵에만 남는다. 패킷 재구성이나 데이터 복원 기능은 없다.

## 5. 소스에서 빌드

Linux x86-64, Git, Go 1.23 이상, BPF backend가 있는 Clang, GCC, Make, Linux UAPI 및 libbpf 개발 헤더, binutils가 필요하다. smoke에는 pkg-config와 libfabric 개발 헤더가 추가로 필요하다.

```bash
git clone https://github.com/changhyuni/efadump.git
cd efadump
make
make test
make smoke
```

Go가 읽는 `bpf/trace.o`는 Make가 먼저 생성한다. 대상 libfabric이 별도 경로에 있다면 해당 패키지의 pkg-config 경로를 설정한다. `make test`는 커널 BTF가 없을 때 CO-RE 재배치 실험만 건너뛴다. `EFADUMP_TEST_BTF`로 별도의 x86-64 vmlinux BTF 경로를 줄 수 있다.

[검증 기록과 출처](docs/VALIDATION.md) · [외부 구성 요소의 라이선스](NOTICE.txt)

프로젝트 기본 라이선스는 [BSD-2-Clause](LICENSE)다. BPF 소스 두 개는 각 파일의 SPDX에 명시된 GPL-2.0-only도 선택할 수 있다.
