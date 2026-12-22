# Uruchomienie projektu SSP — krok po kroku

## 0. Zasady stanowiska i wersje

Pakiet stanowi nową wersję dostarczonych skryptów, a nie zmianę na zdalnym GitHubie.
Używamy wyłącznie izolowanej topologii Mininet: h1, h2, h3 oraz IDS. Nie kierujemy ruchu testowego poza tę sieć.
Kontroler: Ryu 4.34 (Python 3.9 zgodnie z pierwotną dokumentacją). IDS: **Snort 2.9**, ze wsparciem `-A unsock`. Snort 3 nie jest zamiennikiem bez zmiany integracji.
W tej wersji nie uruchamiamy `ryu.app.simple_switch_13` równolegle; nasz kontroler przejmuje jego funkcje.

**Status:** testy jednostkowe logiki i składnia zostały sprawdzone. Mininet, OVS, Ryu i Snort nie były dostępne w środowisku przygotowania plików, zatem poniższe uruchomienie jest obowiązkową weryfikacją na maszynie użytkownika. Nie ma jeszcze zmierzonych wyników.

## 1. Przeniesienie plików

Rozpakuj ZIP na Windowsie. Przenieś cały katalog `sdn-reactive-firewall-final` do Ubuntu (np. katalog współdzielony VirtualBox albo SCP), do swojego katalogu domowego.
Nie przenoś samych plików luzem, potrzebna jest struktura katalogów:

```text
sdn-reactive-firewall-final/
  topology.py
  reactive_firewall.py
  policy.py
  run_controller.sh
  check_env.sh
  measure.py
  traffic/
  snort/
  tests/
  docs/
  results/
```

W Ubuntu, w zwykłym terminalu, nie w xterm hosta:

```bash
cd ~/sdn-reactive-firewall-final
ls
bash check_env.sh
```

Jeśli katalog trafił gdzie indziej, zmień ścieżkę. Wynik check_env.sh prześlij do konsultacji.
Jeśli Mininet jest tylko dla Python 2, NIE uruchamiaj tego projektu poleceniem python2 — potrzebna jest wersja Minineta dla Python 3.

## 2. Zależności

Na maszynie Ubuntu sprawdź, czy Mininet z Python 3, Open vSwitch, Ryu i Snort już istnieją. Jeżeli tak, nie reinstaluj ich. W przeciwnym razie dobierz instalację do wersji Ubuntu:

```bash
sudo apt update
apt-cache policy mininet openvswitch-switch snort
```

Jeśli pakiety Mininet i OVS mają kandydatów na instalację:

```bash
sudo apt install -y mininet openvswitch-switch
sudo bash traffic/install-deps.sh
sudo service openvswitch-switch start
python3 -c 'from mininet.net import Mininet; print("OK")'
```

Jeśli nie masz działającego Ryu, a środowisko jest zgodne z pierwotnie używaną konfiguracją, zainstaluj osobne środowisko Pythona 3.9. Poniższe czynności wymagają internetu po stronie VM i zaufania oficjalnemu instalatorowi uv:

```bash
# Tylko jeżeli nie masz już uv i środowiska Ryu:
curl -LsSf https://astral.sh/uv/install.sh | sh
~/.local/bin/uv venv ~/ryu-venv --python 3.9
~/.local/bin/uv pip install --python ~/ryu-venv/bin/python 'setuptools==67.6.1' wheel pbr
~/.local/bin/uv pip install --python ~/ryu-venv/bin/python --no-build-isolation 'ryu==4.34' 'eventlet==0.30.2'
~/ryu-venv/bin/ryu-manager --version
```

Nie uruchamiaj w tym samym czasie Floodlighta lub innych kontrolerów na porcie 6653. Nie zamykaj ich procesów w ciemno. Można sprawdzić `ss -lntp | grep 6653`.

Snort zainstaluj dopiero po sprawdzeniu dostępnej wersji:

```bash
apt-cache policy snort
# Tylko jeśli kandydat jest wersją Snort 2.x
sudo apt install -y snort
snort -V
```

Jeśli brak pakietu albo jest wyłącznie wersja 3.x, zatrzymaj się na tym kroku i przekaż informację o systemie — potrzebna będzie osobna instalacja zgodna z wersją Ubuntu. Rate mode nie wymaga uruchomionego Snorta.

## 3. Testy przed demonstracją

Zwykły terminal, w katalogu projektu:

```bash
python3 -m unittest discover -s tests -v
```

10 testów logiki: match IP/TCP/UDP, izolacja h3, spoofing, dwa okna pomiarowe, reset liczników i obsługa wygaszania w modelu detekcji.

### Terminal 1 — tryb Rate Limiting

```bash
cd ~/sdn-reactive-firewall-final
bash run_controller.sh rate
```

Skrypt podaje ścieżkę nowego logu JSONL. Zostaw terminal otwarty.

### Terminal 2 — Mininet

Jeśli poprzednia instancja Minineta została zakończona i potrzebne jest czyszczenie, wykonaj `sudo mn -c`. Nie rób tego w trakcie innego laboratorium.

```bash
cd ~/sdn-reactive-firewall-final
sudo service openvswitch-switch start
sudo python3 topology.py
```

W terminalu 1 oczekiwany jest komunikat READY, w terminalu 2 komunikat o mirrorze.

W CLI Minineta:

```text
mininet> h1 ping -c 3 10.0.0.2
mininet> h3 ping -c 3 10.0.0.2
mininet> h1 ping -c 3 10.0.0.3
mininet> sh ovs-vsctl list Mirror
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> xterm h2 h3 h1 ids
```

Uwaga: nie używaj pingall jako kryterium stuprocentowej łączności — IDS jest portem lustrzanym, a nie zwykłym klientem sieci.

### Xterm h2 — usługi

```bash
cd ~/sdn-reactive-firewall-final
bash traffic/victim.sh
```

Mininet xterm może mieć HOME=/root, więc polecenie cd z tyldą może prowadzić do złego katalogu. W takim przypadku użyj rzeczywistej ścieżki, np. `cd /home/ubuntu/sdn-reactive-firewall-final` (ustal z polecenia pwd w zwykłym terminalu).

### Xterm h3 — legalny ruch tła

```bash
cd /home/ubuntu/sdn-reactive-firewall-final
bash traffic/background.sh 10.0.0.2
```

Zastąp ścieżkę swoją. W CLI Mininet, niezależnie od generatora:

```text
mininet> h3 curl -fsS http://10.0.0.2/
mininet> h3 ping -c 5 10.0.0.2
```

Pamiętaj: log generatora tła pokazuje rozpoczęcie zadań, a nie gwarantuje sukcesu każdego połączenia. Dlatego sprawdzamy ping i HTTP.

### Xterm ids — test mirrora (bez Snorta)

```bash
tcpdump -ni ids-eth0 -c 10
```

Wygeneruj zwykły ping z h1 lub h3. Widzisz kopię ruchu = port lustrzany działa.

### Xterm h1 — kontrolowany test w Mininecie

Najpierw z terminala Mininet potwierdź komunikację h1 i h3 z h2. Uruchom wybrany oryginalny scenariusz testowy WYŁĄCZNIE w xterm h1. Generator ograniczono do adresu 10.0.0.2 na interfejsie h1-eth0 i limitu czasu. Zacznij od jednego scenariusza ICMP, nie od całej sekwencji demo.

```bash
cd /home/ubuntu/sdn-reactive-firewall-final
bash traffic/attack.sh icmp-flood
```

Obserwuj log Ryu (DETECTED, BLOCK_REQUESTED, BLOCK_CONFIRMED), a w trakcie próby/bezpośrednio po wykryciu:

```text
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> h3 ping -c 3 10.0.0.2
```

Reguła blokująca w table=0 ma priorytet co najmniej 300, match zawiera in_port, IP (o ile nie ma spoofingu), protokół i adres ofiary, akcja drop. Domyślne idle_timeout=5 i hard_timeout=15. Po ustaniu dopasowanego ruchu sprawdź BLOCK_REMOVED i h1 ping do h2. Jeśli ruch trwa po hard_timeout, nowe wykrycie może spowodować nową blokadę — jest to właściwe zachowanie.

Nie obiecujemy gwarantowanego spadku RTT: obciążenie CPU VM, mirror i Snort mają wpływ na wyniki.

### Test dokładności reguły TCP

Zrób osobną próbę w xterm h1, wybierając istniejący scenariusz TCP. Wykonaj w trakcie aktywnej blokady:

```text
mininet> sh ovs-ofctl -O OpenFlow13 dump-flows s1
mininet> h1 ping -c 2 10.0.0.2
mininet> h3 curl -fsS http://10.0.0.2/
```

Oczekujemy, że blokada TCP do portu 80 nie odetnie ICMP i nie dotknie h3; w praktyce pozostały ruch może być opóźniony przez przeciążenie maszyny. W standardowym OF1.3 dopasowujemy TCP/port, a nie same flagi SYN. Ruch TCP tego samego hosta do blokowanej usługi również jest odrzucany.

## 4. Tryb Snort

Zatrzymaj ruch, xtermy (Ctrl-C w skryptach), wyjdź z Minineta (`exit`) i zatrzymaj Ryu (Ctrl-C). W terminalu 1:

```bash
cd ~/sdn-reactive-firewall-final
bash run_controller.sh snort
```

Uruchom ponownie topologię w terminalu 2 i xtermy. Uruchom h2 i h3 jak wyżej. W xterm ids — ścieżka katalogu jak powyżej:

```bash
cd /home/ubuntu/sdn-reactive-firewall-final
bash snort/run_snort.sh --check
bash snort/run_snort.sh
```

Oczekiwany jest poprawny test konfiguracji Snort 2, po nim pasywna praca na ids-eth0. Snort wysyła AlertPkt przez `/tmp/snort_alert`; Ryu dekoduje pakiet i tworzy taką samą regułę blokującą jak tryb rate. Przeprowadź podobną próbę jak w sekcji 3. Jeżeli komunikat dotyczy braku socketu, zweryfikuj, że kontroler działa w trybie snort i że nie pozostała inna instancja Ryu.

## 5. Tryb odniesienia (baseline)

Zatrzymaj działające instancje tak jak w sekcji 4. Uruchom:

```bash
bash run_controller.sh baseline
```

Następnie topologię i hosty identycznie, bez Snorta. W tym trybie nie instaluje się dynamicznych DROP. To punkt odniesienia do oceny RTT i strat pakietów, nie tryb ochrony.
Próby opisano w docs/POMIARY.md.

## 6. Strojenie i diagnostyka

- Jeżeli Ryu nie daje READY, pokaż cały terminal kontrolera i `ovs-vsctl show`.
- Jeżeli Ryu wyświetla OF_ERROR, nie zaliczamy próby: zanotuj typ i kod, poprawiamy problem.
- Jeżeli Snort nie przechodzi -T, pokaż wersję i dokładny błąd; nie zamieniaj automatycznie na Snort 3.
- Jeżeli rate nie wykrywa próby, najpierw sprawdź log `sample`, realne PPS i wyniki ruchu bez ataku; progi muszą wynikać z pomiaru, nie z z góry założonego sukcesu.
- Jeżeli h3 jest blokowany, zapisujemy false positive i kalibrujemy progi na odrębnej próbie.
- Dla kontrolowanego testu można ustawić własne progi przy starcie Ryu (zmienne opisane w README.md), ale nie zmieniaj ich w trakcie serii porównawczej.

Najważniejszy kolejny krok: wykonaj sekcję 1 i pokaż check_env.sh. Dopiero potem potwierdzimy instalację oraz wykonamy rzeczywiste testy razem.
