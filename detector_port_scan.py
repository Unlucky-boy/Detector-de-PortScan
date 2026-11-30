#!/usr/bin/env python3

import argparse
import logging
import sys
import time
from collections import defaultdict, deque


class PortScanDetector:

    def __init__(self, limite_portas=15, janela=10.0, cooldown=60.0,
                 ignorar=None, ao_alertar=None):
        self.limite_portas = limite_portas
        self.janela = janela
        self.cooldown = cooldown
        self.ignorar = set(ignorar or [])
        self.ao_alertar = ao_alertar or (lambda alerta: None)

        self.eventos = defaultdict(deque)
        self.ultimo_alerta = {}
        self._contador = 0

    def registrar(self, origem, destino, porta, tipo="SYN", ts=None):
        if origem in self.ignorar:
            return None

        ts = time.time() if ts is None else ts
        fila = self.eventos[origem]
        fila.append((ts, destino, porta, tipo))

        limite_tempo = ts - self.janela
        while fila and fila[0][0] < limite_tempo:
            fila.popleft()

        self._contador += 1
        if self._contador % 1000 == 0:
            self._limpar(ts)

        portas = {p for _, _, p, _ in fila}
        if len(portas) < self.limite_portas:
            return None

        if ts - self.ultimo_alerta.get(origem, float("-inf")) < self.cooldown:
            return None
        self.ultimo_alerta[origem] = ts

        alerta = {
            "origem": origem,
            "alvos": sorted({d for _, d, _, _ in fila}),
            "qtd_portas": len(portas),
            "portas_exemplo": sorted(portas)[:10],
            "tipos": sorted({t for _, _, _, t in fila}),
            "janela": self.janela,
            "inicio": fila[0][0],
            "fim": ts,
        }
        self.ao_alertar(alerta)
        return alerta

    def _limpar(self, agora):
        for ip in list(self.eventos):
            fila = self.eventos[ip]
            if not fila or fila[-1][0] < agora - self.janela:
                del self.eventos[ip]


VERMELHO, RESET = "\033[91m", "\033[0m"


def configurar_log(arquivo):
    logging.basicConfig(
        filename=arquivo,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )


def emitir_alerta(alerta):
    msg = (
        f"PORT SCAN detectado! origem={alerta['origem']} "
        f"alvo(s)={','.join(alerta['alvos'])} "
        f"{alerta['qtd_portas']} portas em <= {alerta['janela']:.0f}s "
        f"tipo(s)={','.join(alerta['tipos'])} "
        f"exemplo={alerta['portas_exemplo']}"
    )
    print(f"{VERMELHO}[ALERTA]{RESET} {msg}", flush=True)
    logging.warning(msg)


FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def classificar_tcp(flags):
    if flags & (SYN | ACK | RST) == SYN:
        return "SYN"
    if flags == 0:
        return "NULL"
    if flags == FIN:
        return "FIN"
    if flags & (FIN | PSH | URG) == (FIN | PSH | URG):
        return "XMAS"
    return None


def criar_handler(detector, usar_udp=False):
    from scapy.all import IP, IPv6, TCP, UDP

    def handler(pkt):
        if IP in pkt:
            origem, destino = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            origem, destino = pkt[IPv6].src, pkt[IPv6].dst
        else:
            return

        ts = float(pkt.time)
        if TCP in pkt:
            tipo = classificar_tcp(int(pkt[TCP].flags))
            if tipo:
                detector.registrar(origem, destino, pkt[TCP].dport, tipo, ts)
        elif usar_udp and UDP in pkt:
            detector.registrar(origem, destino, pkt[UDP].dport, "UDP", ts)

    return handler


def rodar_demo(detector):
    print("== DEMO: tráfego normal (poucas portas) ==")
    t = time.time()
    for i, porta in enumerate([80, 443, 80, 443, 53]):
        detector.registrar("192.168.0.20", "192.168.0.1", porta, "SYN", t + i)
    print("Nenhum alerta esperado.\n")

    print("== DEMO: IP 192.168.0.66 varrendo portas 1-100 ==")
    t = time.time()
    for i, porta in enumerate(range(1, 101)):
        detector.registrar("192.168.0.66", "192.168.0.1", porta, "SYN",
                           t + i * 0.05)


def main():
    ap = argparse.ArgumentParser(description="Detector de port scan (sniffer)")
    ap.add_argument("-i", "--interface", help="interface de rede (ex: eth0)")
    ap.add_argument("--limite", type=int, default=15,
                    help="nº de portas distintas que dispara o alerta (15)")
    ap.add_argument("--janela", type=float, default=10.0,
                    help="janela de tempo em segundos (10)")
    ap.add_argument("--cooldown", type=float, default=60.0,
                    help="segundos entre alertas do mesmo IP (60)")
    ap.add_argument("--ignorar", nargs="*", default=[],
                    help="IPs confiáveis para ignorar (ex: gateway)")
    ap.add_argument("--udp", action="store_true",
                    help="também contar pacotes UDP (mais ruidoso)")
    ap.add_argument("--log", default="portscan_alertas.log",
                    help="arquivo de log dos alertas")
    ap.add_argument("--pcap", help="analisar um arquivo .pcap em vez de ao vivo")
    ap.add_argument("--demo", action="store_true",
                    help="simula um scan, sem capturar nada")
    args = ap.parse_args()

    configurar_log(args.log)
    detector = PortScanDetector(args.limite, args.janela, args.cooldown,
                                args.ignorar, emitir_alerta)

    if args.demo:
        rodar_demo(detector)
        return

    try:
        from scapy.all import sniff
    except ImportError:
        sys.exit("Scapy não encontrado. Instale com: pip install scapy")

    handler = criar_handler(detector, args.udp)
    filtro = "tcp or udp" if args.udp else "tcp"

    try:
        if args.pcap:
            print(f"Analisando {args.pcap} ...")
            sniff(offline=args.pcap, prn=handler, store=False)
        else:
            print(f"Monitorando (limite={args.limite} portas / "
                  f"{args.janela:.0f}s). Ctrl+C para parar.")
            sniff(iface=args.interface, filter=filtro, prn=handler,
                  store=False)
    except PermissionError:
        sys.exit("Permissão negada: execute com sudo (ou como Administrador).")
    except KeyboardInterrupt:
        print("\nEncerrado.")


if __name__ == "__main__":
    main()
