# Detector de Port Scan

Sniffer em Python que captura pacotes da rede e emite um alerta quando um mesmo IP de origem tenta alcançar muitas portas diferentes em pouco tempo, o comportamento clássico de uma varredura feita com `nmap`, `masscan` e similares.

Projeto desenvolvido para a disciplina **Tópicos Especiais em Redes de Computadores** (UFAL), por Sérgio Barros e João Gabriel.

> **Aviso:** use apenas em redes e máquinas próprias ou com autorização expressa. Fazer port scan sem permissão pode ser crime.

## Como funciona

A regra de detecção é simples:

> **IP X contactou ≥ `LIMITE` portas distintas em ≤ `JANELA` segundos**

Por padrão, 15 portas em 10 segundos. O programa segue cinco etapas:

```
Captura (Scapy) → Filtro (TCP) → Flags (tipo de scan) → Janela (portas por IP) → Alerta (tela + log)
```

O código é dividido em duas partes independentes:

- **`PortScanDetector`**: decide se há um scan, usando uma janela deslizante por IP. Não depende do Scapy e é fácil de testar.
- **Funções do Scapy**: apenas capturam e classificam os pacotes.

Por causa dessa separação, o modo `--demo` roda sem root e sem rede.

### Tipos de varredura reconhecidos

| Tipo | Flags TCP | Exemplo de nmap |
|------|-----------|-----------------|
| SYN  | SYN sem ACK | `nmap -sS` / `-sT` |
| NULL | nenhuma flag | `nmap -sN` |
| FIN  | só FIN | `nmap -sF` |
| XMAS | FIN + PSH + URG | `nmap -sX` |
| UDP  | opcional (`--udp`), mais ruidoso | `nmap -sU` |

Pacotes SYN+ACK não são contados, pois são respostas de servidores e não sondagens. IPv4 e IPv6 são suportados.

## Requisitos

- Python 3
- [Scapy](https://scapy.net/)
- Linux/macOS: execução com root. Windows: instalar o [Npcap](https://npcap.com/)
- `nmap` (apenas para testar)

```bash
pip install scapy
sudo apt install nmap
```

## Uso

```bash
# Monitorar uma interface ao vivo
sudo python3 detector_port_scan.py -i eth0

# Ajustando a regra
sudo python3 detector_port_scan.py -i eth0 --limite 10 --janela 5

# Analisar um arquivo .pcap
python3 detector_port_scan.py --pcap captura.pcap

# Modo demonstração (sem root e sem rede)
python3 detector_port_scan.py --demo
```

### Opções

| Opção | Descrição | Padrão |
|-------|-----------|--------|
| `-i`, `--interface` | Interface de rede (ex.: `eth0`, `lo`) | – |
| `--limite` | Nº de portas distintas que dispara o alerta | `15` |
| `--janela` | Janela de tempo, em segundos | `10` |
| `--cooldown` | Segundos entre alertas do mesmo IP | `60` |
| `--ignorar` | IPs confiáveis a ignorar (ex.: gateway) | – |
| `--udp` | Também contar pacotes UDP | desligado |
| `--log` | Arquivo de log dos alertas | `portscan_alertas.log` |
| `--pcap` | Analisar um `.pcap` em vez de captura ao vivo | – |
| `--demo` | Simula um scan, sem capturar nada | – |

## Testando na própria máquina

Em um terminal, ligue o detector na interface de loopback:

```bash
sudo python3 detector_port_scan.py -i lo
```

Em outro, dispare os scans contra `127.0.0.1`:

```bash
nmap -p 80,443 127.0.0.1           # tráfego normal: sem alerta
sudo nmap -sS -p 1-100 127.0.0.1   # scan SYN: alerta
sudo nmap -sX -p 1-100 127.0.0.1   # scan XMAS: alerta
sudo nmap -sS -T1 -p 1-100 127.0.0.1   # scan lento: escapa da janela
```

Ao detectar um scan, o programa mostra um alerta em vermelho no terminal e grava uma linha no log:

```
[ALERTA] PORT SCAN detectado! origem=127.0.0.1 alvo(s)=127.0.0.1 15 portas em <= 10s tipo(s)=SYN exemplo=[1, 2, 3, ...]
```

> Após um alerta, o mesmo IP só gera outro depois do `--cooldown`. Para repetir testes em sequência, reinicie o detector.

### Gerando um `.pcap` de teste

```python
from scapy.all import IP, TCP, wrpcap

pacotes, t = [], 1000.0
for porta in range(20, 60):
    p = IP(src="10.0.0.66", dst="10.0.0.1") / TCP(dport=porta, flags="S")
    t += 0.05
    p.time = t
    pacotes.append(p)
wrpcap("scan_exemplo.pcap", pacotes)
```

```bash
python3 detector_port_scan.py --pcap scan_exemplo.pcap
```

## Limitações e melhorias

| Limitação | Como melhorar |
|-----------|---------------|
| Scan lento escapa da janela de 10 s (ex.: `nmap -T1`) | Somar uma janela longa (ex.: 100 portas em 10 min) |
| Scan distribuído (cada IP toca poucas portas) | Agrupar por rede de origem ou por alvo |
| IP falsificado ou isca (`nmap -D`) | Correlacionar com respostas recebidas e TTL |
| Falsos positivos (monitoramento, scanners de vulnerabilidade) | Lista `--ignorar` e lista de IPs autorizados |
| Só vê o tráfego que passa pela interface | Rodar no gateway ou usar porta espelhada (SPAN) |
| Apenas alerta, não bloqueia | Integrar com `iptables`, e-mail ou Telegram, com cuidado para não bloquear inocentes |

O limite e a janela são ajustáveis justamente para equilibrar a detecção de mais scans contra o número de falsos alarmes.
