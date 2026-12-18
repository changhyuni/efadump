# efadump 사용 가이드

[프로젝트 소개와 빌드](../README.ko.md) · [English](USAGE.md) · [검증한 환경](VALIDATION.md) · [PR과 릴리스](RELEASING.md)

**WRITE 호출 중 재시도 가능한 반환이 몇 건인지**부터 확인해 보자. 아래 예제는 Linux x86-64에서 동작한다. 저장소에서 `make`를 실행했거나 배포 압축 파일을 풀었다면 최상위 디렉터리에서 시작한다. 파일을 여는 데는 EFA 장비나 관리자 권한이 필요 없다.

## 1. 6건으로 시작하기

```bash
./bin/efadump -D
./bin/efadump -i demo -w job.pcapng
./bin/efadump -r job.pcapng -ttt -q 'write'
./bin/efadump -r job.pcapng --count 'write and bytes >= 1MiB and retry'
```

세 번째 명령은 다음 두 줄을 출력한다. 네 번째 명령의 표준 출력은 `1`이다.

```text
DEMO 00:00:00.000000 4242 WRITE 1048576B retry
DEMO 00:00:00.000021 4242 WRITE 1048576B accepted
```

첫 번째 WRITE가 재시도 가능한 `-11`을 반환했다. 그로부터 21µs 뒤에 같은 크기의 WRITE가 접수됐다. 두 호출의 요청 ID가 같거나 네트워크에서 재전송이 일어났다고 결론 내릴 수는 없다. `accepted`는 호출 접수를 의미한다. 원격 완료는 별도로 확인해야 한다.

이미 `job.pcapng`가 있다면 새 이름을 쓰거나 `examples/efadump-demo.pcapng`를 바로 읽는다. 생성 파일의 기본 권한은 0600이다. 실패 시 일부 데이터가 남을 수 있어 종료 코드도 확인한다.

## 2. 어느 지점을 볼지 고르기

| 입력 | 관찰하는 내용 | 필요한 조건 |
|---|---|---|
| `-i driver` 또는 `-i 1` | 드라이버 MR 등록·해제 반환 | 호스트 PID, EFA 모듈, BTF, kprobe 권한 |
| `-i ofi` 또는 `-i 2` | 지원하는 libfabric EFA 함수의 호출 크기와 반환 | 호스트 PID, BTF, uprobe.multi, 일치하는 심볼 |
| `-i both` 또는 `-i 3` | 위 두 계층을 동시에 관찰 | 두 조건 모두 충족. `-i any`도 같은 PID에 한정 |
| `-i hook` 또는 `-i 4` | 표준 입력의 libfabric trace 로그에서 요청과 CQ 항목 추출 | 앱 시작 시 trace hook 활성화 |
| `-i demo` 또는 `-i 5` | 고정된 합성 이벤트 6건 | 추가 장비 불필요 |
| `-r 파일` 또는 `-r -` | 저장된 파일 또는 표준 입력 재생 | efadump/1 형식의 pcapng·pcap |

실제 노드에서는 권한이 있는 테스트 워크로드의 **호스트 PID**를 확인한다. 컨테이너 내부 PID와 다를 수 있다. 기본 관찰 시간은 10초다. `--duration 0`이면 Ctrl+C, 프로세스 종료 또는 지정한 건수에 도달할 때까지 실행한다.

```bash
PID=12345  # 실제 테스트 rank의 호스트 PID로 교체
./bin/efadump doctor --pid "$PID"
sudo ./bin/efadump -i driver --pid "$PID" --duration 5s --mr-summary
sudo ./bin/efadump -i both --pid "$PID" --duration 30s -B 8192 -c 100 'write or mr'
```

심볼을 찾을 수 없으면 먼저 `driver`만 사용한다. 분리된 심볼을 쓸 때는 `--lib`에 프로세스에 매핑된 파일을, `--symbols`에 일치하는 GNU build ID의 디버그 파일을 준다. `-B`는 라이브 링 버퍼 크기다. 기본 4096 KiB이며 4~262144 범위의 2의 거듭제곱을 받는다. `ring_dropped`와 `map_failures`가 증가하면 이벤트가 빠질 수 있다. 표현식은 사용자 공간에서 처리되므로 좁은 필터도 프로브 호출 비용을 없애지 못한다.

## 3. 필터 만들기

옵션을 먼저 쓰고 표현식 전체를 작은따옴표로 감싼다. 괄호, `not`, `and`, `or` 순으로 적용한다. 공백으로 붙인 두 조건은 AND다. 필드와 값은 대소문자를 구분하지 않는다.

| 확인할 내용 | 필터 | 데모 결과 |
|---|---|---:|
| 큰 WRITE 재시도 | `write bytes >= 1MiB retry` | 1 |
| 특정 프로세스의 실패 또는 재시도 | `pid 4242 and (error or retry)` | 1 |
| 드라이버 MR, 원격 읽기·쓰기 허용 | `driver mr remote RW` | 2 |
| CUDA로 선언한 등록 | `op MR and hmem CUDA` | 1 |
| 반환까지 3µs 넘게 걸린 WRITE | `write and call > 3us` | 1 |
| 특정 MR의 등록과 해제 | `tag m18e70` | 2 |
| 128바이트 이하인 요청 | `less 128` | 1 |

- 숫자 필드 `pid tid bytes len size rc call call_ns`에서 `= == != < <= > >=`를 쓴다. 크기는 기본 바이트, `KB MB GB`는 1000 기준, `KiB MiB GiB`는 1024 기준이다. 시간은 기본 ns이며 `3us`나 `1ms`도 된다. `greater`와 `less`는 경계를 포함한다.
- 문자열 필드 `op provider source status remote hmem tag`는 `= == !=`를 지원한다. 값이 없으면 `!=`도 성립하지 않는다. `mr`은 모든 MR 계열, `op MR`은 이름이 정확히 MR인 이벤트다. `source ofi`와 `provider efa`는 관찰 계층과 통신 공급자를 구분한다.
- `dmabuf incomplete synthetic`을 단독으로 쓸 수 있다. `--errors`는 오류와 재시도를 모두 고른다. `--min-bytes`는 기존 동작대로 오류와 재시도를 유지한다. 크기 조건을 엄격히 적용하려면 `bytes >= 1MiB`를 쓴다.
- `-F`는 한 파일에서 필터를 읽는다. `#` 뒤는 주석이다. 식과 파일을 동시에 주지 않는다. 최대 64 KiB, 256토큰을 지원한다.

```bash
printf '%s\n' 'write and (retry or error) # failed submissions' > failures.filter
./bin/efadump -r job.pcapng -F failures.filter -c 3 --json
./bin/efadump -r examples/sockets-loopback.pcapng --count 'hook and cq'
```

마지막 명령은 로컬 sockets 통신에서 관측한 완료 큐 항목 4건을 센다.

## 4. tcpdump 옵션과 대응하기

| 옵션 | efadump에서의 동작 |
|---|---|
| `-D -i -L` | 소스 목록, 소스 선택, 링크 타입 확인. `-D`와 `-L`은 독립 실행 |
| `-c 10`, `--count` | 조건에 맞는 10건에서 종료, 매칭 건수만 출력 |
| `-q`, `-v -vv -vvv`, `-#` | 간단히 보기, 세부 정보 늘리기, 행 번호 표시 |
| `-t -tt -ttt -tttt -ttttt` | 시간 숨김, Unix 시각, 이전 표시 행과의 간격, UTC 날짜와 시각, 첫 표시 행부터 경과 시간 |
| `--nano --micro` | 시간 표시 자릿수. hook의 초 단위 원본 정밀도는 그대로 유지 |
| `-A -x -X` | 검증한 이벤트 JSON을 ASCII, 16진수, 둘 다로 표시 |
| `-n -nn -U -l` | 숫자 표기와 즉시 쓰기가 기본이어서 호환 옵션으로 수용 |
| `-r -V -w --print` | 파일 재생, 여러 파일 순차 처리, 저장, 저장하면서 화면에도 표시 |

`-X`에 애플리케이션 바이트는 없다. `host`, `port`, `tcp` 같은 패킷 필터와 스냅 길이 `-s`, NIC의 promiscuous 모드, 일반 Ethernet 캡처는 지원하지 않는다. `-L`은 Wireshark Upper PDU 252를 표시한다. `-r`은 해당 링크 타입에 담긴 efadump 이벤트를 읽는다. 출력은 항상 pcapng다.

## 5. 파일 저장과 순환

```bash
./bin/efadump -r job.pcapng -w retries.pcapng --print 'retry'
printf '%s\n' job.pcapng examples/sockets-loopback.pcapng > list.txt
./bin/efadump -V list.txt --count
./bin/efadump -r job.pcapng -w - 'write' | wireshark -k -i -
./bin/efadump -i demo -w part.pcapng -C 1KiB -W 3
```

- `-V`는 현재 디렉터리 기준 경로를 한 줄에 하나씩 읽는다. 위 예제에서는 총 15건이다. 시간순으로 다시 정렬하지 않는다.
- `-C 50 -W 4 -w rank.pcapng`는 50 MB 단위로 `rank.pcapng0`부터 `rank.pcapng3`까지 순환한다. 이번 실행에서 만든 파일만 재사용한다. 레코드 하나가 제한을 넘으면 분할 없이 해당 파일에 쓴다.
- `-G 60 -W 5 -w 'rank-%Y%m%d-%H%M%S.pcapng'`는 첫 매칭 이벤트부터 기록된 시각 기준 60초 단위로 나눈다. 여섯 번째 파일을 열기 직전에 종료한다. 빈 구간은 건너뛴다. 템플릿이 없으면 `.0000`부터 붙인다.
- `-C`와 `-G`는 하나만 쓴다. 순환 저장 시 경로는 필수다. `-w -`는 바이너리 출력 전용이며 `--print`는 이름 있는 파일에서만 쓴다. `--json`으로 동시에 보려면 `--print`를 같이 쓴다.
- 종료 요약은 stderr로 간다. `events`는 필터 적용 전 읽은 수, `shown`은 조건을 만족해 출력 대상으로 선택된 수다. `-c`로 멈추면 남은 입력은 읽지 않는다.

## 6. MR 등록과 해제 읽기

```bash
./bin/efadump -r job.pcapng --mr-summary 'driver and mr'
```

데모는 `mr_registered=1 mr_paired=1 mr_unpaired=0`, `mr_peak=1 mr_max_ns=3698000`이다. 드라이버가 성공을 반환한 등록과 해제를 PID와 임시 MR 태그로 연결했다. 가장 긴 관찰 간격은 **3.698ms**다. 같은 작업의 provider MR은 중복 집계하지 않는다.

집계는 표시 필터보다 먼저 처리한다. `-c`로 끊거나 캡처가 짧으면 닫히지 않은 태그가 남는다. `-V`의 파일 경계와 pcapng 섹션 경계에서는 연결을 초기화한다. `mr_unpaired`만으로 누수를 확정할 수 없다. `mr_unmatched_close`는 등록을 보지 못한 해제, `mr_untagged`는 태그 없는 등록, `mr_ambiguous`는 태그 중복 또는 역순, `mr_overflow`는 활성 태그 65,536개 상한 때문에 추적하지 못한 등록이다.

[Wireshark 필드와 실제 노드 점검](../README.ko.md) · [기여 방법](../CONTRIBUTING.md) · [릴리스 관리](RELEASING.md)
