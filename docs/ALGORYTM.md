# Wysokopoziomowy algorytm reaktywnego firewalla
Projekt SSP — materiał na spotkanie 14 stycznia 2027

## Cel

Wykryć nadmierny/złośliwy ruch kierowany do hosta h2, rozpoznać źródło i rodzaj komunikacji, a następnie ograniczyć tylko dopasowaną klasę ruchu. Po upływie ustawionego czasu przywrócić normalne przetwarzanie pakietów.

Projekt używa osobno dwóch trybów detekcji (Snort oraz Rate Limiting) i wspólnego mechanizmu odpowiedzi.

## Dane wejściowe i wyjściowe

Wejście: znana topologia (h1, h2, h3, ids), statystyki przepływów albo alert Snorta, progi, czas próbkowania oraz idle_timeout / hard_timeout.

Wyjście: reguła OpenFlow DROP w table 0, potwierdzenie przetworzenia polecenia przez OVS, zapis zdarzenia, automatyczne wygaśnięcie reguły.

## Pseudokod

```text
START
Wczytaj konfigurację i wybierz tryb: BASELINE, RATE lub SNORT
Po połączeniu s1 z kontrolerem:
    zainstaluj reguły przekazywania MAC w tablicy 1
    zainstaluj reguły klasyfikacji/monitoringu IPv4 w tablicy 0
    zaczekaj na BarrierReply potwierdzające konfigurację
    jeśli wystąpił błąd OpenFlow, nie rozpoczynaj detekcji

DOPÓKI kontroler działa:
    JEŻELI tryb = BASELINE:
        nie instaluj blokad

    JEŻELI tryb = RATE:
        co interwał T:
            pobierz statystyki wyłącznie reguł monitorujących
            zaczekaj na komplet odpowiedzi
            DLA każdej klasy ruchu do h2:
                jeżeli licznik jest nowy lub nieprawidłowy:
                    zapamiętaj punkt odniesienia; przejdź dalej
                PPS = (licznik_obecny - licznik_poprzedni) / delta_t
                jeżeli aktywna blokada pokrywa tę klasę:
                    wyzeruj serię przekroczeń; przejdź dalej
                jeżeli PPS > próg_protokołu:
                    zwiększ serię przekroczeń
                w przeciwnym razie:
                    wyzeruj serię przekroczeń
                zapamiętaj bieżący pomiar
                jeżeli seria >= K:
                    wykonaj MITIGACJA(klasa, Rate)

    JEŻELI tryb = SNORT:
        zaczekaj na AlertPkt z gniazda uniksowego
        jeżeli alert nie odpowiada lokalnej sygnaturze:
            pomiń
        odczytaj MAC, IPv4, protokół i port docelowy
        odrzuć alert spoza chronionego celu lub nieznanego portu
        na podstawie MAC rozpoznaj port wejściowy
        jeżeli IP źródła nie odpowiada portowi:
            oznacz IP źródła jako niewiarygodne
        wykonaj MITIGACJA(klasa, Snort)

PROCEDURA MITIGACJA(klasa, detektor):
    jeżeli aktywna blokada już pokrywa klasę:
        nie instaluj duplikatu i nie resetuj timeoutów
        zakończ procedurę

    match = in_port + IPv4 + IP ofiary + protokół
    jeżeli IP źródłowy wiarygodny:
        dodaj IP źródłowy do match
    jeżeli znany port docelowy TCP/UDP:
        dodaj port docelowy do match

    zainstaluj w table 0 regułę:
        priorytet 300–311, wyższy od forwardingu
        akcja DROP
        idle_timeout = 5 s; hard_timeout = 15 s
        flaga SEND_FLOW_REM

    zapisz DETECTED i BLOCK_REQUESTED
    po BarrierReply zapisz BLOCK_CONFIRMED (czas reakcji kontrolera)
    przy błędzie OpenFlow odnotuj nieudaną instalację

PO ZDARZENIU FLOW_REMOVED:
    usuń blokadę z rejestru aktywnego
    wyzeruj serię przekroczeń pokrytej klasy
    zapisz powód wygaśnięcia, czas życia i liczniki DROP
    dalszy ruch znów pasuje do normalnych reguł
    jeśli zagrożenie powróci, możliwa jest kolejna blokada
```

Uwaga: pętle i zdarzenia Ryu są asynchroniczne. Pseudokod opisuje zależności logiczne, a nie wykonywanie jednej blokującej pętli na wszystkie zdarzenia.

## Przykład precyzyjnego match — wykryte zagrożenie TCP do portu 80

```text
table=0, priority=311,
in_port=1, eth_type=0x0800,
ipv4_src=10.0.0.1, ipv4_dst=10.0.0.2,
ip_proto=6, tcp_dst=80,
idle_timeout=5, hard_timeout=15, actions=drop
```

ICMP oraz legalny ruch h3 nie pasują do tej reguły. Ruch TCP z h1 do h2 na porcie 80 jest odrzucany niezależnie od flag TCP — klasyczne OpenFlow 1.3 nie gwarantuje dopasowania samych flag SYN.

W przypadku spoofingu IP w tym stanowisku reguła pozostaje związana z portem wejściowym (na podstawie znanego hosta i MAC w trybie Snort) i celem. Blokada nie podąża za samym deklarowanym adresem IP.

## Zgodność z implementacją

| Krok | Kod |
|---|---|
| Inicjalizacja obu tablic | reactive_firewall.py: switch_features |
| Dobór klas i match | policy.py: monitoring_rules, TrafficKey |
| Odpytywanie i pomiar PPS | reactive_firewall.py: _monitor, flow_stats; policy.py: RateTracker |
| Obsługa alertu Unix socket | reactive_firewall.py: snort_alert; snort/local.rules |
| Decyzja o precyzyjnym blokowaniu | policy.py: candidate_from_alert, TrafficKey.covers; reactive_firewall.py: _block |
| Potwierdzenie i wygaśnięcie | reactive_firewall.py: barrier_reply, flow_removed |
| Logi i pomiar | reactive_firewall.py: _event; measure.py |

## Uzasadnienie wyborów

- Odrębne tablice dają precyzyjne liczniki IPv4 i zachowują prostą obsługę MAC.
- Reguły klasyfikacji są stałe, bo stanowisko ma znane adresy; w dynamicznej sieci należałoby dodać mechanizm odkrywania/mappingu hostów.
- Próg PPS i liczba kolejnych okien są parametrami eksperymentalnymi, nie wbudowaną gwarancją detekcji.
- Porównanie ma wspólną mitygację, ale różne cechy detekcji. Snort analizuje sygnatury i progi, rate liczy pakiety.
- Testy fizyczne wykonamy na docelowej VM. Pseudokod opisuje dostarczoną implementację, nie stan potwierdzony pomiarami.
