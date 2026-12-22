# Metodyka badawcza — pomiary SSP

## Plan

Wszystkie próby wykonujemy w tej samej izolowanej topologii, na tej samej VM,
z tymi samymi ustawieniami mitygacji. Przed każdą serią wyczyść stan poprzez normalne zatrzymanie i ponowne uruchomienie kontrolera oraz topologii.

1. Kalibracja: legalny ruch h3 bez ataku (np. 60 s), zanotuj maksymalne obserwowane PPS i ewentualne blokady.
2. Baseline: bez aktywnej obrony, legalny ruch oraz osobna próba kontrolowanego scenariusza ICMP.
3. Rate: powtórz próbę ICMP, zanotuj wykrycie, blokadę, jakość ruchu legalnego i odzyskanie komunikacji.
4. Snort: powtórz próbę na tych samych warunkach.
5. Analogiczne osobne próby TCP (opcjonalnie UDP po przygotowaniu bezpiecznego laboratoryjnego scenariusza) — szczególnie sprawdź, że TCP do usługi może być blokowany bez blokowania ICMP.
6. Powtórz próbę bez ataku dla każdego aktywnego trybu przy różnym natężeniu legalnego ruchu, aby zbadać false positive. Wpływ natężenia oceniaj na podstawie rzeczywistych PPS.
7. Powtórz każdy podstawowy scenariusz minimum 3 razy (docelowo 5). Ustal progi przed serią, a nie po obejrzeniu wyników konkretnej próby.

Pierwotna dokumentacja zawiera scenariusze spoofingu i skanowania. Nie są wymagane do podstawowego porównania DoS. Skanowanie portów nie jest objęte własnym wybranym algorytmem. Snort z filtrem by_src nie gwarantuje detekcji losowych adresów źródłowych.

## Rejestracja

Ryu zapisuje JSONL (plik podany przy starcie). Ważne pola:

| Zdarzenie | Znaczenie |
|---|---|
| start | ustawienia próby |
| ready | Ryu otrzymał BarrierReply po konfiguracji s1 bez zgłoszonych błędów |
| sample | PPS i liczba kolejnych przekroczeń (tryb rate) |
| detected | detektor przekazał klasę do mitygacji |
| block_requested | wysłano FlowMod i BarrierRequest |
| block_confirmed | odebrano BarrierReply; brak wcześniejszego błędu FlowMod |
| block_removed | powód wygaszenia, czas życia, liczba odrzuconych pakietów |
| of_error / block_failed | próba nieudana — nie traktować jej jako sukcesu |

W oddzielnym xterm h3 lub CLI uruchom kontrolowany ping podczas całego okna pomiarowego; plik musi trafić do katalogu results:

```text
mininet> h3 ping -n -D -i 0.2 -w 30 10.0.0.2 > /home/ubuntu/sdn-reactive-firewall-final/results/rate01-ping.txt
```

CLI jest zajęte na czas ping. Test h1 można uruchomić w jego już otwartym xterm. Ścieżkę zamień na swój katalog. Ustal i zachowaj takie samo okno przed/po próbie dla porównywanych trybów.

Bezpośrednio przed pojedynczą próbą w xterm h1:

```bash
python3 measure.py mark results/markers.jsonl rate01 start
# Bezpośrednio po tym uruchom pojedynczy, istniejący scenariusz testowy w h1.
# Gdy scenariusz się zakończy:
python3 measure.py mark results/markers.jsonl rate01 end
```

Znacznik start poprzedza faktyczny początek generowania pakietów — **jest przybliżony**. Nie mylimy go z dokładnym pomiarem czasu pierwszego pakietu atakującego. Do dokładnego czasu potrzebny osobny zapis PCAP/timestamp pierwszego pakietu.

Po wygaśnięciu reguły, z normalnego terminala w katalogu projektu:
```bash
python3 measure.py summary results/NAZWA_LOGU.jsonl \
  --markers results/markers.jsonl --trial rate01 \
  --ping results/rate01-ping.txt --output results/rate01-summary.json
```

Dla prób bez ataku nie podawaj znaczników lub oznacz nimi okno legalnego ruchu, a każdą nieuzasadnioną blokadę klasyfikuj jako false positive. Przy powtarzanych pomiarach stosuj osobne pliki logów i unikalne nazwy prób. Po przerwaniu kontrolera przed upływem reguły nie będzie kompletnego FlowRemoved — nie traktuj braku wpisu jako zera odrzuconych pakietów.

## Metryki

- Czas od wykrycia przez kontroler do BarrierReply: podany w controller_ms, nie obejmuje czasu do wykrycia w Snorcie ani oczekiwania na próbkowanie rate.
- Przybliżony czas od markera start do pierwszego potwierdzonego DROP h1: miara end-to-end z narzutem ręcznego uruchomienia.
- Średni RTT i straty h3: z podsumowania ping w tym samym oknie.
- Liczba potwierdzonych blokad h3: false positives w założonej roli h3. W próbie wyłącznie legalnej każda blokada powinna być oceniona jako potencjalnie fałszywa.
- Wygaszenie: BLOCK_REMOVED podaje czas życia oraz powód (idle/hard), a ping/HTTP po blokadzie pozwalają ocenić odzyskanie łączności.
- Skuteczność: potwierdź dopasowanie reguły do ruchu i wzrost licznika DROP; sam BarrierReply nie jest dowodem poprawnej jakości ruchu.
- Wykrywalność prób: liczba poprawnie wykrytych prób / liczba prób z atakiem.
- Fałszywe alarmy: liczba potwierdzonych blokad w próbach bez ataku i odsetek prób bez ataku, w których nastąpiła co najmniej jedna niezasadna blokada. Nie zgłaszaj procentowego FPR pakietów bez odpowiedniego mianownika.

## Tabela porównawcza do uzupełnienia

Nie ma jeszcze wyników z docelowego stanowiska. Plik results/measurements.csv zawiera puste pola, wypełniaj po pomiarach.

| Tryb | Scenariusz | Próba | Czas reakcji [ms] | Śr. RTT h3 [ms] | Straty h3 [%] | FP h3 | Powód wygaśnięcia |
|---|---|---|---|---|---|---|---|
| baseline | ICMP | 1 | nie dotyczy | pomiar | pomiar | nie dotyczy | nie dotyczy |
| rate | ICMP | 1 | pomiar | pomiar | pomiar | pomiar | pomiar |
| snort | ICMP | 1 | pomiar | pomiar | pomiar | pomiar | pomiar |

## Materiały na obronę

Zrób zrzuty:
1. topologii i portów oraz mirrora,
2. legalnego ruchu i działających usług,
3. wykrycia przez Rate,
4. wykrycia przez Snort,
5. dump-flows z dokładnym match IP/L4 i timeoutami,
6. działającego pingu/HTTP legalnego klienta podczas blokady,
7. logu BLOCK_REMOVED i odzyskanej łączności,
8. tabeli wyników (rzeczywiste pomiary).

Na zajęcia 14 stycznia: przedstaw docs/ALGORYTM.md i docs/Schemat_blokowy_SDN.png,
pokaż działanie dotychczas potwierdzone na VM, a nie tylko pseudokod.
