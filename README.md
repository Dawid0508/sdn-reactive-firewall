# SDN Reactive Firewall — projekt SSP

Celem jest porównanie dwóch mechanizmów detekcji ruchu zalewowego: sygnatur IDS (Snort 2.9) i progowej detekcji na podstawie statystyk OpenFlow (Ryu). Oba korzystają z identycznego modułu mitygacji. Reguła DROP wygasa automatycznie i nie musi blokować całej komunikacji hosta.

## Gdzie zacząć

1. **START.md** — przygotowanie VM, uruchomienie i demonstracja.
2. **docs/ALGORYTM.md** — wysokopoziomowy algorytm i pseudokod.
3. **docs/Schemat_blokowy_SDN.png** — schemat do przedstawienia prowadzącemu.
4. **docs/POMIARY.md** — plan eksperymentu, pomiar i interpretacja.
5. **docs/README_ORIGINAL.md** — pierwotna dokumentacja z literaturą (archiwalna; w razie sprzeczności obowiązuje nowy README i START).

## Topologia

| Host | IP | MAC | Port s1 | Rola |
|---|---|---|---|---|
| h1 | 10.0.0.1 | 00:00:00:00:00:01 | 1 | kontrolowany ruch atakujący |
| h2 | 10.0.0.2 | 00:00:00:00:00:02 | 2 | ofiara/usługi HTTP, iperf3, UDP |
| h3 | 10.0.0.3 | 00:00:00:00:00:03 | 3 | klient legalny |
| ids | 10.0.0.4 | 00:00:00:00:00:04 | 4 | Snort, wyłącznie port mirror |

s1: DPID=1, OpenFlow 1.3, OVS failMode=secure; Ryu na 127.0.0.1:6653. Topologia ma stałe adresy i porty, aby jednoznacznie przypisywać ruch. Nie jest to uniwersalny kontroler dla dowolnej topologii. Port 4 jest zarezerwowany dla mirrora, a nie dla zwykłej komunikacji.

## Implementacja

- Table 0: reguły monitorujące 44 klasy strumieni do h2; normalny IP przypisany do portu ma wyższy priorytet niż fallback z dowolnym IP. Klasy per port, IP, protokół i znane porty usług. Priorytety monitorowania 50, 60, 100, 110; zwykły ruch z portów 1–3 przechodzi z priorytetem 1.
- Table 1: przekazywanie L2 na podstawie stałych MAC hostów i portów; broadcast w obrębie portów 1–3. Domyślne nieznane unicast/multicast nie są przekazywane, co jest wystarczające dla IPv4/ARP w tej topologii.
- Table 0: dynamiczne reguły DROP o priorytecie 300–311, wyższym dla bardziej szczegółowego match. Stan kontrolera synchronizowany przez FlowRemoved. Powtarzające się alerty nie resetują limitów aktywnej reguły.
- Rate: odczyt FlowStats (tylko cookie monitorów), kompletne odpowiedzi multipart, PPS = delta licznika podzielona przez rzeczywisty czas. Brak podwójnego zliczania przez oddzielną tablicę MAC. Próbki po restarcie i po luce są odrzucane.
- Snort: pasywna kopia ruchu, własne sygnatury ICMP echo, TCP SYN oraz UDP z detection_filter. EventAlert dostarcza pakiet Ethernet i IP. Dedykowane sygnatury są filtrowane po własnych identyfikujących nazwach.
- Mitygacja: normalnie in_port + IPv4 src/dst + ip_proto, dodatkowo tcp_dst/udp_dst, jeśli ustalono port. Gdy IP jest niezgodny z portem/MAC hosta, fallback nie używa IP źródła, ale zawęża do portu wejściowego, IP ofiary i protokołu/usługi.
- Baseline: identyczne forwarding i monitoring OVS, bez reakcji kontrolera.

## Zmienne konfiguracyjne

| Zmienna | Domyślnie | Znaczenie |
|---|---:|---|
| FW_INTERVAL | 1.0 | interwał odpytywania w sekundach |
| FW_CONSECUTIVE | 2 | kolejne przekroczenia progu |
| FW_ICMP_PPS | 100 | próg ICMP, pakiety/s |
| FW_TCP_PPS | 4000 | próg TCP, pakiety/s |
| FW_UDP_PPS | 3500 | próg UDP, pakiety/s |
| FW_IDLE_TIMEOUT | 5 | czas bez dopasowania, sekundy |
| FW_HARD_TIMEOUT | 15 | maksymalny czas życia wpisu, sekundy |
| FW_LOG | results/tryb-data.jsonl | plik zdarzeń |
| RYU_MANAGER | ~/ryu-venv/bin/ryu-manager | ścieżka do Ryu |

Wartości są początkowymi parametrami eksperymentalnymi, nie zweryfikowanymi wynikami. Sygnatury i progi Snorta są w snort/local.rules (ICMP 100, SYN 200, UDP 3500 w 1 s, per IP źródłowy). Porównujemy konfiguracje o różnych cechach detekcji; TCP rate nie rozpoznaje flag SYN, a Snort analizuje sygnaturę. Dla uczciwego porównania parametry obydwu mechanizmów zapisujemy i nie zmieniamy podczas serii. Tryb 'portscan' oryginalnego generatora NIE jest objęty własnym algorytmem.

## Ograniczenia

- Całkowity spoofing IP nie musi zostać wykryty przez Snort z filtrem by_src; rate może wykryć klasę fallback wg portu. Zakładamy wiarygodne przypisanie MAC do hosta w tej emulacji, nie bronimy się przed dowolną zmianą MAC.
- Rate mierzy PPS per klasa, nie liczbę nowych połączeń; ruch rozłożony na różne klasy może ominąć każdy indywidualny próg. Dla nieznanych portów usługi fallback może blokować szerszą klasę danego protokołu.
- Standardowy OpenFlow 1.3 nie gwarantuje match po flagach TCP; po wykryciu SYN blokujemy TCP do portu/usługi.
- Wygaszenie reguły nie oznacza gwarancji powrotu do łączności, jeśli atak nadal trwa.
- failMode=secure nie przechodzi automatycznie w autonomous forwarding po awarii kontrolera; stałe istniejące przepływy mogą jednak nadal działać. Nie należy interpretować go jako pełnej blokady ruchu od chwili utraty kontrolera.
- Snort 2.9 i Ryu 4.34 to zależności starszego laboratorium; używamy ich wyłącznie w izolowanym stanowisku.
- Brak pełnego testu integracyjnego na maszynie przygotowującej pliki. Parametry i wyniki potwierdzamy na VM, nie wpisujemy wymyślonych danych.

## Literatura

- Manso, Moura, Serrão, 2019, _SDN-Based Intrusion Detection System for Early Detection and Mitigation of DDoS Attacks_, DOI 10.3390/info10030106.
- Birkinshaw, Rouka, Vassilakis, 2019, _Implementing an intrusion detection and prevention system using software-defined networking_, DOI 10.1016/j.jnca.2019.03.005.
- Ryu: [Snort Integration](https://ryu.readthedocs.io/en/latest/snort_integrate.html), [Traffic Monitor](https://book.ryu-sdn.org/en/html/traffic_monitor.html), [parametry](https://ryu.readthedocs.io/en/stable/parameters.html).
- Snort 2: [README.UNSOCK](https://www.snort.org/document/readme-unsock), [podręcznik Snort 2](https://sources.debian.org/data/main/s/snort/2.9.2.2-3/doc/snort_manual.pdf).
- [Specyfikacja OpenFlow 1.3.3](https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.3.pdf).
