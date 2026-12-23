## Socr Network
SOCR Network은 클라이언트가 중앙 서버에 접속할 때 특정 아이피 주소나 도메인에 의존하지 않고, 중앙 서버 또는 중앙 서버와 연결된 릴레이를 자율적으로 탐색하여 연결할 수 있는 네트워크 입니다. 또한 클라이언트 역시 중앙 서버와 연결된 릴레이가 될 수 있어, 중앙 서버로 향하는 네트워크 구조가 스스로 형성되고 재생될 수 있습니다.

## 네트워크 구조 및 동작
- Server (S)
  - PS일 수도 있고 CR일 수도 있는 서버 입니다.
- Primary Server (PS)
  - 클라이언트들이 보유하고 있는 공개키에 대응하는 비밀키를 보유하고 있는 실제 중앙 서버 입니다.
- Client Relay (CR)
  - 자신이 접속한 S와 자신에게 접속한 클라이언트 사이의 UDP/TCP 트래픽을 그대로 중계하는 클라이언트 입니다.
- Client (C)
  - S에 연결하는 클라이언트 입니다.

### 구조
논리적인 연결은 항상 아래와 같습니다.  
**C**: `C <-> S`  
**CR**: `C <-> CR <-> S`  
**PS**: `C <-> PS`  

하지만 실제 연결은 아래와 같이 구성될 수 있습니다.  
1. `C <-> CR1 <-> CR2 <-> PS`  
2. `C <-> PS`

여기서 PS는 C와 CR을 구별하지 않으며 모두 동등한 C로 취급하고, C는 PS와 CR을 구별하지 않으며 모두 동등한 S로 취급합니다.

### 클라이언트 동작
1. S와 연결하기 위해 지정된 CIDR(S가 존재할 가능성이 높은 CIDR)을 스캔 합니다.
2. 해당 S를 통해 PS의 암호학적 신원에 도달할 수 있는지 검증 합니다.
3. S를 성공적으로 탐색한 뒤, 안정적인 데이터 전달을 위해 TCP 연결을 시작 합니다.
4. S와의 연결이 끊어지면 새로 찾은 S와의 연결을 진행하고(2, 3번), 세션 복구가 가능하다면 복구 합니다.
5. CR이 될 수 있는 환경인 경우, CR이 되어 S와 C의 트래픽을 해석 없이 중계 합니다.

이러한 클라이언트의 창발적인 동작 덕분에 PS로 향하는 네트워크 구조는 전체 경로를 인지하거나 관리하는 주체가 존재하지 않고 노드 간 합의가 없어도 자연스럽게 형성됩니다. 또한 PS로 향하는 경로에 문제가 생기는 경우 클라이언트는 새로운 경로를 스스로 탐색하여 PS로 향하는 네트워크 경로가 재생될 수 있습니다.

## 프로토콜
### Challenge
모든 Challenge 패킷은 S의 빠른 탐색과 검증을 위해 UDP를 기반으로 전송 됩니다.

- RQF
  - 형식: `[magic number:4][type:1][discovery:1][id:64]`
    - Magic Number: `20100222`
    - Packet Type: `0`
    - Discovery: 값이 `1`인 경우, 새로운 세션을 생성하지 않습니다.
    - ID: Challenge 이후 세션의 식별자로 사용되는 아이디 입니다.
  - S에게 암호학적인 증명과 세션 등록을 요청하는 패킷 입니다. S를 탐색하는 과정에서는 Discovery의 값을 `1`로 설정해 새로운 세션의 생성을 방지 합니다.

- RPF
  - 형식: `[magic number:4][type:1][listen port:2][signature:64]`
    - Magic Number: `20100222`
    - Packet Type: `1`
    - Listen Port: Transport 서버가 대기하고 있는 TCP 포트 입니다.
    - Signature: `[listen port:2][id:64]`을 PS가 보유한 비밀키를 사용하여 ED25519 알고리즘으로 서명한 서명값 입니다.
  - RQF에서 전달 받은 세션의 ID를 사용할 수 있는 경우 C에게 반환하는 패킷 입니다. Discovery가 아닌 경우 세션 등록이 완료된 후 반환하며, Discovery인 경우 새로운 세션을 생성하지 않고 암호학적 검증을 위한 패킷만 반환 합니다.

- UIF
  - 형식: `[magic number:4][type:1][id:64]`
    - Magic Number: `20100222`
    - Packet Type: `2`
    - ID: RQF를 통해 C에게 전달 받은 ID 입니다.
  - RQF를 통해 전달 받은 세션 ID가 이미 사용 중인 경우 C에게 반환하는 패킷 입니다.

### Transport
모든 Transport 패킷은 신뢰성을 위해 TCP를 기반으로 전송 됩니다. 또한 데이터 전송 시 Noise Protocol을 사용하여 PS와 C의 통신을 보호 합니다.

- IF
  - 형식: `[type:1][id:64]`
    - Type: `0`
    - ID: Challenge RQF에서 사용한 세션 아이디를 넣는 필드 입니다.
  - S와의 TCP 연결 수립 후 Challenge RQF에서 등록해둔 세션의 시작을 위해 전송하는 패킷 입니다. TCP 연결 수립 후 5초 안에 IF 패킷을 전송해야 합니다.

- SDF
  - 형식: `[type:1][data length:4][data:n]`
    - Type: `1`
    - Data Length: data의 길이를 나타내는 필드 입니다. 암호화되어 있는 경우 평문 데이터의 길이에 16바이트가 추가 됩니다.
    - Data: 데이터를 나타내는 필드 입니다.
  - 데이터를 전송하는 패킷 입니다. Noise Handshake를 교환하는 동안은 암호화되지 않고 data를 평문으로 전송 합니다.

- DRCF
  - 형식: `[type:1][data hash:32+16]`
    - Type: `2`
    - Data Hash: SDF에서 받은 데이터의 해시값을 나타내는 필드 입니다. 해시값은 SHA-256으로 계산하며, SDF의 Data가 암호화되어 있는 경우 해독 후 평문 데이터의 해시값을 계산 합니다. Noise Handshake 이후에는 계산한 해시값 역시 암호화하여 나타냅니다.
  - SDF 패킷을 수신 후 5초 안에 반환해야 하는 패킷 입니다. 악성 CR이 의도적으로 데이터를 전송하지 않거나 지연시키는 경우와 네트워크 장애 또는 과도한 지연을 탐지하기 위한 패킷 입니다. 5초 안에 정상적인 DRCF를 수신하지 못한 경우 현재 Transport 연결을 종료하여 새로운 S를 탐색할 수 있도록 합니다.

- RSTRK
  - 형식: `[type:1][public key:32+16]`
    - Type: `3`
    - Public Key: C가 생성한 ED25519의 공개키를 암호화하여 나타내는 필드 입니다. 추후 세션 복구 시 복구키로 사용 됩니다.
  - Noise Handshake 이후 전송되는 패킷 입니다. 추후 세션 복구를 위한 복구키를 등록하는 패킷 입니다.

- RSTRQ
  - 형식: `[type:1][id:64][timestamp:8][signature:64]`
    - Type: `4`
    - ID: 세션 아이디를 나타내는 필드 입니다.
    - Timestamp: 패킷을 생성할 당시 타임스탬프를 나타내는 필드 입니다.
    - Signature: 복구키에 대응하는 비밀키로 `[id:64][timestamp:8]`를 서명하여 나타낸 서명 값 입니다.
  - 기존 Transport 연결이 종료된 경우 세션은 복구를 위해 최소 5초 동안 유지 됩니다. 세션이 유지되는 동안 새로운 TCP 연결을 생성한 후 RSTRQ 패킷을 보내면 복구 과정이 진행될 수 있습니다. RSTRQ 패킷은 제한이 있어 같은 세션 아이디로 복구 요청을 5초에 한 번밖에 보내지 못합니다.

- RSTRV (SDF Payload)
  - 형식: `[id:64][signature:64]`
    - ID: 세션의 아이디를 나타내는 필드 입니다.
    - Signature: 세션의 아이디를 복구키에 대응하는 비밀키로 서명한 값 입니다.
  - RSTRQ 이후 새로운 Noise Handshake가 수립되면, 해당 Handshake를 수행한 주체가 세션의 보유자가 맞는지 검증하기 위한 패킷으로 암호화된 SDF 패킷으로 전송 됩니다.

## 사용 방법
### Scanner
- Config
  ```go
  type Config struct {
    Delay    uint
    CIDRs    []string
    ResultCh chan string
    PubKey   ed25519.PublicKey
  }
  ```
  - `Delay`: 스캔 간격을 μs 단위로 설정하는 변수 입니다.
  - `CIDRs`: S가 존재할 가능성이 높은 CIDR들을 나타내는 string 슬라이스 입니다.
  - `ResultCh`: S를 성공적으로 탐색 및 검증한 경우, S의 IPv4 주소를 전달하는 채널 입니다.
  - `PubKey`: PS의 공개키를 설정하는 변수 입니다.
- API
  - `func (cfg *Config) Start() error`
    - S 탐색을 시작 합니다.
  - `func (cfg *Config) Stop() error`
    - S 탐색을 중단 합니다.

### PS
- Session Handler
  - `type HandlerFunc func(sess *transport.Session)`
- Config
  ```go
  type Config struct {
    ListenPort     uint16
    SessionHandler HandlerFunc
    XPubKey        []byte
    XPrivKey       []byte
    EPrivKey       ed25519.PrivateKey
  }
  ```
  - `ListenPort`: Transport TCP 서버가 대기할 포트 입니다.
  - `SessionHandler`: 새로운 세션이 정상적으로 수립된 후 호출되는 함수 입니다.
  - `XPubKey`: Noise Protocol에서 사용하는 X25519 공개키 입니다.
  - `XPrivKey`: Noise Protocol에서 사용하는 X25519 비밀키 입니다.
  - `EPrivKey`: Challenge Response를 서명하는 ED25519 비밀키 입니다.
- API
  - `func (cfg *Config) Start() error`
    - PS를 실행 합니다.

### Challenge
- API
  - `func Request(addr string, pubKey ed25519.PublicKey, discovery bool) ([64]byte, uint16, error)`
    - Challenge Request를 보냅니다.
    - 인자:
      - `addr`: S 후보의 IPv4 주소를 나타내는 문자열 입니다.
      - `pubKey`: S 검증에 사용할 PS의 Ed25519 공개키 입니다.
      - `discovery`: 세션을 생성하지 않는 Discovery 요청 여부를 나타냅니다.
    - 반환값:
      - `[64]byte`: 세션 ID 입니다.
      - `uint16`: Transport 서버가 대기 중인 TCP 포트 입니다.
      - `error`: 요청 또는 S 검증 과정에서 발생한 오류 입니다.
  - `func Listen(port uint16, privKey ed25519.PrivateKey) error`
    - Challenge 서버를 UDP 포트 `2222`에서 대기시킵니다.
    - 인자:
      - `port`: Challenge Response를 통해 클라이언트에게 전달할 Transport TCP 포트 입니다.
      - `privKey`: Challenge Response 서명에 사용할 PS의 Ed25519 비밀키 입니다.
    - 반환값:
      - `error`: Listen 과정에서 발생한 오류 입니다.

### Transport
- Config
  ```go
  type Config struct {
    Addr   string
    Port   uint16
    ID     [64]byte
    PubKey []byte
  }
  ```
  - `Addr`: 연결할 S의 IPv4 주소를 나타내는 문자열 입니다.
  - `Port`: S의 Transport TCP 서버가 대기 중인 포트 입니다.
  - `ID`: Challenge를 통해 등록한 세션 ID 입니다.
  - `PubKey`: Noise Protocol에서 PS 검증에 사용할 X25519 공개키 입니다.
- API
  - `func (cfg *Config) Connect() (*Session, error)`
    - S에 연결하여 세션을 수립합니다.
    - 반환값:
      - `*Session`: 수립된 세션 입니다.
      - `error`: 연결 또는 세션 수립 과정에서 발생한 오류 입니다.

  - `func (sess *Session) Send(data []byte) error`
    - 세션을 통해 데이터를 전송합니다.
    - 인자:
      - `data`: 전송할 데이터 입니다.
    - 반환값:
      - `error`: 데이터 전송 과정에서 발생한 오류 입니다.

  - `func (sess *Session) ReadAvailable() int`
    - 현재 세션에서 읽을 수 있는 데이터의 크기를 반환합니다.
    - 반환값:
      - `int`: 현재 읽을 수 있는 데이터의 크기 입니다.

  - `func (sess *Session) Read(n int) ([]byte, error)`
    - 세션에서 지정한 크기만큼 데이터를 읽습니다.
    - 인자:
      - `n`: 읽을 데이터의 크기 입니다.
    - 반환값:
      - `[]byte`: 읽은 데이터 입니다.
      - `error`: 데이터 읽기 과정에서 발생한 오류 입니다.

  - `func (sess *Session) IsConnected() bool`
    - 현재 세션의 Transport 연결 상태를 확인합니다.
    - 반환값:
      - `bool`: Transport가 연결되어 있는지 여부를 나타냅니다.

  - `func (sess *Session) ChangeS(cfg *Config, addr string, port uint16) error`
    - 기존 세션을 유지하면서 새로운 S로 Transport를 변경합니다.
    - 인자:
      - `cfg`: 새로운 Transport의 Noise Handshake에 사용할 설정 입니다.
      - `addr`: 새로 연결할 S의 IPv4 주소를 나타내는 문자열 입니다.
      - `port`: 새로 연결할 S의 Transport TCP 포트 입니다.
    - 반환값:
      - `error`: Transport 변경 또는 세션 복구 과정에서 발생한 오류 입니다.

  - `func (sess *Session) CloseTransport()`
    - 현재 세션의 Transport 연결을 종료합니다.
    - 세션은 종료하지 않습니다.

  - `func (sess *Session) Close()`
    - 세션과 현재 Transport 연결을 종료합니다.

### Relay
- Config
  ```go
  type Config struct {
    SAddr   string
    TCPPort uint16
  }
  ```
  - `SAddr`: Relay가 연결할 상위 S의 IPv4 주소를 나타내는 문자열 입니다.
  - `TCPPort`: 상위 S의 Transport TCP 포트이자, 하위 클라이언트의 Transport 연결을 대기할 TCP 포트 입니다.
- API
  - `func (cfg *Config) Start() (context.CancelFunc, error)`
    - Client Relay를 실행하고 Challenge 및 Transport 통신을 상위 S로 전달합니다.
    - 반환값:
      - `context.CancelFunc`: 실행 중인 Relay를 종료하기 위한 함수 입니다.
      - `error`: Relay 실행 과정에서 발생한 오류 입니다.
