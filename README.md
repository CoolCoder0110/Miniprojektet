Markdown

# Mini-Projekt: WireGuard Policy Engine

Detta projekt är en dynamisk, policy-styrd åtkomstportal för WireGuard. Det fungerar som en "Zero Trust Policy Engine" i miniatyr.

Systemet låter en användare logga in på en webbportal, autentisera sig mot en FreeIPA LDAP-server och – om de tillhör rätt grupp – få en tidsbegränsad WireGuard-konfiguration. Denna konfiguration ger dem endast åtkomst till specifika, fördefinierade resurser.

---

## 💡 Kärnkoncept (Zero Trust)

Detta är inte en traditionell "full-tunnel" VPN. Istället tillämpar systemet flera Zero Trust-principer:

* **Identitet som kontrollpunkt:** Åtkomst baseras på *vem du är* (validerat mot FreeIPA), inte var du är (din IP-adress).
* **Minsta möjliga åtkomst (Least Privilege):** En användare får inte tillgång till hela nätverket. Policyn (t.ex. `team8`) ger endast tillgång till en specifik IP (`192.168.199.1`) och inget annat.
* **Just-in-Time (JIT) Åtkomst:** Åtkomsten är inte permanent. Den skapas "just in time" och återkallas automatiskt efter 1 timme.
* **Dynamisk policy-implementation:** Systemet agerar som en **Policy Enforcement Point (PEP)**. Det verkställer dynamiskt regler (genom `ufw` och `wg`) baserat på policyn som definieras i FreeIPA (**Policy Definition Point - PDP**).

---

## ✨ Funktioner

Systemet implementerar hela det efterfrågade flödet:

1.  ✅ **Inloggning:** En webbportal (`login.html`) som autentiserar användare mot FreeIPA via LDAPS.
2.  ✅ **Policyfråga:** Kontrollerar att den autentiserade användaren är medlem i den krävda LDAP-gruppen (`cn=team8,...`).
3.  ✅ **Dynamisk provisionering:**
    * Genererar ett nytt, unikt WireGuard-nyckelpar (`wg genkey`).
    * Allokerar en ledig IP-adress (`192.168.199.10` - `.19`) från en fördefinierad pool.
    * Lägger till den nya peern på serverns `wg0`-interface (`sudo wg set...`).
    * Skapar en specifik brandväggsregel (`sudo ufw allow...`) som endast tillåter trafik från klientens nya IP till målservern (`192.168.199.1`).
4.  ✅ **Utdelning:** Skickar en färdig `.conf`-fil för omedelbar nedladdning till användaren.
5.  ✅ **Begränsning i tid:** En `threading.Timer` startas som automatiskt kör en städfunktion efter 1 timme (3600 sekunder). Denna funktion tar bort brandväggsregeln och WireGuard-peern, vilket omedelbart bryter anslutningen.
6.  ✅ **(Valfritt) Dashboard:** En enkel vy på `/dashboard` som visar alla aktiva provisionerade sessioner, deras IP, när de går ut, och (genom `wg dump`) deras "latest handshake"-status.

---

## ⚙️ Teknisk Arkitektur

* **Applikation:** Python 3 med **Flask** (lättvikts-webbserver).
* **Identitet:** **ldap3**-biblioteket för LDAPS-kommunikation med FreeIPA.
* **VPN:** `subprocess`-anrop till `wg-tools` (`wg`) för att dynamiskt hantera peers.
* **Brandvägg:** `subprocess`-anrop till **UFW** (Uncomplicated Firewall) för att dynamiskt skapa och ta bort regler.
* **Status-hantering:** En Python dictionary i minnet som håller reda på aktiva sessioner och en `threading.Lock` för att hantera IP-poolen säkert.

---

## 🛠️ Installation och Konfiguration

Följ dessa steg för att sätta upp servern.

### 1. Förutsättningar

* En Linux-server (din `elev server`-server) där du är `student`-användare.
* `python3` och `python3-pip` installerat.
* `wireguard-tools` (`wg`-kommandot) installerat.
* `ufw` installerat och aktiverat.
* Nätverksåtkomst från servern till din FreeIPA LDAP-server (`172.20.1.11:636`).

### 2. Projektstruktur

Se till att dina filer ligger i följande struktur:

```bash
miniproject-wireguard-script/
├── policy_engine.py
└── templates/
    ├── dashboard.html
    └── login.html
```

### 3. Installera Python-beroenden

Installera de Python-paket som krävs. Kör detta som din vanliga användare.

```bash
pip3 install --user Flask ldap3
```

### 4. Konfigurera sudoers (Kritiskt steg)

Webbapplikationen körs som student-användaren, men den måste kunna utföra administrativa kommandon (wg och ufw) som root utan att fråga om lösenord.

Öppna sudoers-filen för redigering:

```bash
sudo visudo
```

Lägg till följande rad längst ner i filen. Var noggrann med sökvägarna. (Du kan verifiera dem med `which wg` och `which ufw`).

```
# Tillåt student-användaren att köra wg och ufw-kommandon utan lösenord
student ALL=(ALL) NOPASSWD: /usr/bin/wg, /usr/sbin/ufw
```

## 🚀 Användning

**Starta applikationen:** Kör skriptet från din terminal:

```bash
python3 policy_engine.py
```

Servern kommer nu att köra på `http://0.0.0.0:5000`.

**Användarflöde (Webbläsare):**

1. Öppna din webbläsare och gå till `http://95.216.204.34:5000`.
2. Logga in med ett användarkonto som är medlem i `team8` i FreeIPA.
3. Om inloggningen och policy-kollen lyckas kommer din webbläsare automatiskt att ladda ner en fil (t.ex. `alice_wg.conf`).

**Klient-anslutning:**

1. Importera `.conf`-filen i din lokala WireGuard-klient (på din laptop eller mobil).
2. Aktivera tunneln.

**Verifiering (Dashboard):**

1. Gå till `http://95.216.204.34:5000/dashboard`.
2. Du kommer nu se din användare i listan, med status "Aktiv" och en "Senaste Handskakning"-tid.

**Automatisk nedkoppling:**

1. Efter exakt en timme kommer städfunktionen att köras på servern.
2. Brandväggsregeln och WireGuard-peern tas bort.
3. Din klients anslutning kommer att brytas och kan inte återansluta med den gamla konfigurationsfilen.

---

## ⚠️ Säkerhet och Varningar

* **HTTP (Klartext-lösenord):** Flask-servern körs över HTTP. Det innebär att ditt LDAP-lösenord skickas i klartext över nätverket. Detta är endast acceptabelt i en stängd labbmiljö. I en riktig implementation måste denna applikation köras bakom en reverse proxy (t.ex. Nginx eller Caddy) som hanterar HTTPS/SSL.

* **sudoers: NOPASSWD-regeln** är en säkerhetsrisk. Om en angripare hittar en sårbarhet i Flask-appen kan de potentiellt exekvera kommandon som root (begränsat till `wg` och `ufw`).

* **Status i minnet:** Systemet lagrar alla aktiva sessioner och timers i serverns RAM-minne. Om du startar om `policy_engine.py`-skriptet kommer all status att raderas. Detta innebär att alla aktiva brandväggsregler och WireGuard-peers blir "övergivna" (orphaned) och kommer inte att städas upp. För en produktionslösning skulle en persistent databas (som SQLite eller Redis) krävas.
