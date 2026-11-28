# Painel de Monitoramento de Rede em Tempo Real (SOC / NOC)

Painel web local em tempo real para monitoramento de tráfego de rede, conexões por processo, dispositivos ativos na LAN e alertas Blue Team no **Windows**, construído em Python puro (sem dependências externas e sem exigir privilégios de Administrador ou Npcap).

## Funcionalidades

- **Telemetria nativa de alta velocidade (`win_net_telemetry.py`):** leitura direta via Windows IP Helper API (`iphlpapi.dll`: `GetIfTable2`, `GetExtendedTcpTable`, `GetExtendedUdpTable`, `GetIpNetTable`, `GetTcpStatisticsEx`, `GetUdpStatisticsEx`) e `kernel32.dll` para resolução de PID → executável.
- **Stream em tempo real via SSE (`server.py`):** atualização contínua a cada `1s` com janela histórica de `120s`, cálculo de largura de banda (`RX`/`TX`), taxa de pacotes (`PPS`) e retransmissões TCP.
- **Alertas Blue Team / SOC:**
  - Monitoramento de integridade do MAC do gateway (detecção de possível *ARP Spoofing*);
  - Detecção de conexões externas em portas sensíveis/não-criptografadas (`FTP`, `Telnet`, `HTTP`, `SMB`, `RDP`, `VNC`, etc.);
  - Alertas de pico de `SYN_SENT`, `TIME_WAIT` e retransmissões TCP;
  - Filtros de exibição do **Wireshark** e comandos **`tshark`** copiáveis com um clique em cada alerta.
- **Dashboard interativo (`dashboard.html`):** gráfico em Canvas (Mbps/Kbps e PPS), seletor de interface, Top Processos, Top Hosts Remotos (rDNS assíncrono), tabela filtrável de conexões TCP/UDP, tabela ARP com varredura sob demanda da sub-rede (`Varrer Rede Local`) e exportação de snapshot em JSON.

## Requisitos

- Windows 10/11
- Python 3.10+ (apenas biblioteca padrão — nenhuma instalação `pip` necessária)

## Como executar

```powershell
python server.py --host 127.0.0.1 --port 8765 --interval 1.0
```

Depois, abra no navegador:

```text
http://127.0.0.1:8765
```

## Estrutura do projeto

- `server.py` — Servidor HTTP, SSE (`/api/stream`), REST (`/api/snapshot`, `POST /api/scan-lan`) e motor de alertas.
- `win_net_telemetry.py` — Coletor Win32 via `ctypes` (`iphlpapi.dll` e `kernel32.dll`).
- `dashboard.html` — Interface web (HTML/CSS/JS puro, dark mode).
- `SKILL.md` — Diretrizes de análise forense e segurança defensiva com Wireshark/`tshark`.
