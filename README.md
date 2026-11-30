# Detector de Port Scan

Ferramenta em Python para identificar possíveis varreduras de portas a partir dos pacotes visíveis em uma interface de rede ou armazenados em um arquivo PCAP. O detector gera alertas no terminal e os registra em arquivo; ele não bloqueia conexões.

Projeto desenvolvido para a disciplina **Tópicos Especiais em Redes de Computadores** (UFAL), por Sérgio Barros e João Gabriel.

> **Uso responsável:** capture tráfego somente em redes próprias ou com autorização expressa. Os exemplos de varredura deste README usam exclusivamente a interface de loopback da própria máquina.

## Como funciona

Por padrão, o programa gera um alerta quando um mesmo IP de origem envia pacotes para **15 ou mais portas de destino distintas em até 10 segundos**. O contador agrega as portas observadas para a origem, mesmo quando os pacotes se destinam a IPs diferentes.

O detector mantém uma janela deslizante por IP de origem e aplica um intervalo de 60 segundos entre alertas da mesma origem. A regra é heurística: um alerta indica comportamento compatível com uma varredura, não confirma por si só uma atividade maliciosa.

| Tráfego contabilizado | Condição |
|---|---|
| TCP SYN | SYN sem ACK ou RST |
| TCP NULL | Nenhuma flag TCP |
| TCP FIN | Somente a flag FIN |
| TCP XMAS | FIN, PSH e URG presentes |
| UDP | Opcional, habilitado com `--udp` |

O código separa a lógica de contagem (`PortScanDetector`) da captura feita pelo Scapy. Por isso, `--demo` pode ser executado sem Scapy, privilégios elevados ou captura de rede.

## Requisitos

- Python 3
- Scapy para captura ao vivo ou leitura de arquivos PCAP
- Para captura ao vivo: privilégios de administrador/root e suporte de captura do sistema
  - Windows: instale o [Npcap](https://npcap.com/) e execute o terminal como administrador.
  - Linux/macOS: execute com `sudo`.
- Nmap é opcional e necessário somente para o teste local descrito abaixo.

Instale o Scapy:

```bash
python -m pip install scapy
```

No Windows, use `py -m pip install scapy` se o comando `python` não estiver disponível.

## Início rápido

Execute a demonstração sintética, que não captura tráfego:

```bash
python detector_port_scan.py --demo
```

Monitore uma interface (substitua `eth0` pelo nome da interface apropriada):

```bash
sudo python3 detector_port_scan.py --interface eth0
```

No Windows, abra o terminal como administrador:

```powershell
py detector_port_scan.py --interface "Ethernet"
```

Analise um arquivo PCAP sem iniciar captura ao vivo:

```bash
python3 detector_port_scan.py --pcap captura.pcap
```

Para incluir pacotes UDP, acrescente `--udp`:

```bash
python3 detector_port_scan.py --pcap captura.pcap --udp
```

## Opções

| Opção | Descrição | Padrão |
|---|---|---|
| `-i`, `--interface` | Interface usada na captura ao vivo | Interface padrão do Scapy |
| `--limite` | Número de portas distintas que dispara um alerta | `15` |
| `--janela` | Janela de observação, em segundos | `10` |
| `--cooldown` | Intervalo mínimo entre alertas da mesma origem, em segundos | `60` |
| `--ignorar` | Um ou mais endereços IP de origem a ignorar | Nenhum |
| `--udp` | Inclui pacotes UDP na contagem | Desativado |
| `--log` | Caminho do arquivo de log de alertas | `portscan_alertas.log` |
| `--pcap` | Lê pacotes de um arquivo PCAP em vez de capturar ao vivo | Nenhum |
| `--demo` | Executa eventos sintéticos, sem captura de rede | Desativado |

Exemplo com parâmetros ajustados:

```bash
sudo python3 detector_port_scan.py \
  --interface eth0 \
  --limite 10 \
  --janela 5 \
  --cooldown 30 \
  --ignorar 192.168.0.1
```

`--pcap` e captura ao vivo são modos alternativos. O filtro TCP/UDP é aplicado à captura ao vivo; ao ler um PCAP, o programa percorre os pacotes do arquivo e a opção `--udp` controla se os pacotes UDP são contabilizados.

## Teste local autorizado

É possível validar a captura na própria máquina usando a interface de loopback. Em um terminal, inicie o detector:

```bash
sudo python3 detector_port_scan.py --interface lo
```

Em outro terminal, gere tráfego apenas para a própria máquina:

```bash
nmap -p 80,443 127.0.0.1
sudo nmap -sS -p 1-100 127.0.0.1
```

Use `lo` no Linux, `lo0` no macOS ou a interface de loopback correspondente no Windows. A disponibilidade e o nome variam conforme o sistema e a configuração do Npcap.

Um alerta aparece no terminal e é registrado no arquivo indicado por `--log`. O exemplo de saída é semelhante a:

```text
[ALERTA] PORT SCAN detectado! origem=127.0.0.1 alvo(s)=127.0.0.1 15 portas em <= 10s tipo(s)=SYN exemplo=[1, 2, 3, ...]
```

O mesmo IP de origem só pode gerar outro alerta após o período de `--cooldown`. Para repetir o teste imediatamente, reinicie o detector ou reduza o cooldown.

## Limitações

- A detecção depende do limite e da janela configurados. Varreduras lentas podem não atingir o limite a tempo.
- A contagem agrega portas por origem, sem separar os endereços de destino; tráfego legítimo para vários destinos também pode gerar falsos positivos.
- Varreduras distribuídas entre várias origens podem passar despercebidas.
- O detector só observa o tráfego que chega à interface monitorada. Para monitorar uma rede inteira, é necessário que o tráfego passe pelo sensor ou seja espelhado para ele.
- A opção `--udp` pode aumentar falsos positivos; a ferramenta não verifica respostas UDP para confirmar uma varredura.
- O programa alerta, mas não bloqueia nem mitiga o tráfego.

Use `--limite`, `--janela`, `--cooldown` e `--ignorar` para adaptar a regra ao ambiente e reduzir falsos positivos.
