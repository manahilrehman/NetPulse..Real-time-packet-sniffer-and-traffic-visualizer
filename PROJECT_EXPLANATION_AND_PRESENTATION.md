# NetPulse — Complete Project Guide, Concepts & Presentation Script

Yeh file bilkul **zero level (beginner)** se lekar **poori web application** aur **live cloud deployment** tak har ek cheez ko asaan zubaan mein samjhati hai — taake aap khud ek baar padh kar sab samajh sakein, aur class ya Sir ke saamne confident ho kar present kar sakein.

---

## Part 1: Project Kya Hai? (1-Minute Asaan Misaal)

Sochiye aap ka computer ek **Ghar** hai aur Internet ek **Shehar (City)** hai.
Jab aap YouTube, Google, ya WhatsApp kholte hain, to aap ke laptop aur internet servers ke beech hazaaron chhote-chhote **parcels (lifafe)** aate jaate hain.

**NetPulse** ek **Digital Security Guard & X-Ray Machine** hai jo aap ke Wi-Fi par baith kar:
1. Ginta hai ke kitne lifafe (Packets) aaye aur gaye, aur kis speed se aa rahe hain.
2. Yeh batata hai ke kaunsa lifafa **tala-band (HTTPS/TLS Encrypted)** hai aur kis mein data **khula (Plaintext / Image)** ja raha hai.
3. Agar koi ek jagah se achanak **hamla ya bheed (Burst / Port Scan / DNS Flood)** kare, to foran **Security Alert** bajata hai.
4. Har cheez ko live **3D Network Map, Graphs, Tables, Conversations, Diagnostic Tools, aur Audit Report** mein dikhata hai.

---

## Part 2: Har Technical Word Ka Asaan Matlab (A to Z Glossary)

| Term | Asaan Matlab (Everyday Example) | Project Mein Kahan Nazar Aata Hai |
| :--- | :--- | :--- |
| **Python** | Ek programming language (code likhne ki zubaan) jisme hum ne NetPulse ka dimagh (backend) banaya hai. | Server chalane ke liye (`python app.py`). |
| **PowerShell** | Windows ka text-command wala terminal (black/blue window) jahan se hum programs start karte hain. | Server run karne ke liye. |
| **Run as Administrator** | Windows mein "Malik ki Ijazat". Normal programs Wi-Fi ke packets nahi dekh sakte; Admin permission se Windows live packets pakadne deta hai. | Live Wi-Fi capture start karne ke liye zaroori hai. |
| **Packet** | Internet par bheje jane wale data ka ek chhota sa tukda (jaise ek digital khat/parcel). | Har row jo table mein dikhti hai wo 1 packet hai. |
| **IP Address** | Har device ya website ka number-wala address (jaise kisi ghar ka address hota hai, e.g. `192.168.100.40` ya `140.82.121.6`). | Source, Destination, Top Sources, aur Alerts mein. |
| **Private / LAN IP** | Aap ke apne ghar, office, ya university Wi-Fi ke andar ke devices ka address (aksar `192.168.x.x` ya `10.x.x.x`). | Top Sources & Inspector mein `LAN / Private` badge. |
| **Public IP** | Asal bahar ke internet ki websites/servers ka address (jaise Google ya GitHub ka server). | Top Sources & Inspector mein `Public` badge. |
| **Loopback (`127.0.0.1`)** | Aap ke apne hi laptop ka andarooni address ("apne aap se baat karna"). Jab browser mein `127.0.0.1:8000` kholte hain to laptop khud ke banaye hue server se baat karta hai. | URL bar aur Loopback scope badge mein. |
| **Port** | Ek computer ke andar alag-alag kaamon ke liye bane hue **numbered darwaze** (jaise Port `443` = HTTPS, Port `80` = HTTP, Port `53` = DNS). | IP ke baad `:443` ya `:80` likha hota hai. |
| **HTTPS & TLS** | **HTTPS** = Safe/Locked website traffic. **TLS** = woh taala (encryption technology) jo aap ke passwords aur messages ko scramble kar deti hai taake koi beech mein padh na sake. | Green `HTTPS/TLS` badge aur Inspector ka green box. |
| **SNI (Server Name Indication)** | Jab tala-band (`HTTPS`) connection shuru hota hai, to lifafe ke **bahar** sirf website ka naam likha hota hai (jaise `github.com`), andar ka data phir bhi locked rehta hai. | Packet details, **3D Map**, aur **Top Domains** mein. |
| **TCP** | Reliable connection rule — data bhejne se pehle verify karta hai ke har packet sahi pahuncha ya nahi (websites ke liye use hota hai). | Blue `TCP` badge. |
| **UDP** | Tez speed wala connection rule — bina zyada checking ke data bhejta hai (video calls, gaming, DNS ke liye use hota hai). | Purple `UDP` badge. |
| **DNS** | Internet ki **Phonebook**. Jab aap `google.com` likhte hain, to DNS us naam ko IP number mein badalta hai. | Orange `DNS` badge aur **Tools** mein DNS Lookup. |
| **ICMP** | Network check karne wale chhote signals (jaise `ping` karke dekhna ke internet chal raha hai ya nahi). | Teal `ICMP` badge. |
| **Payload** | Lifafe (packet) ke **andar ka asal saman** (text, image, ya encrypted data). | Packet Inspector ka neeche wala hissa. |
| **ASCII** | Computer ke numbers ko insaanon ke padhne wale letters (`A, B, C, GET, HTTP`) mein dikhane ka tareeqa. | Packet Inspector mein `Hex / ASCII` tab ke right side par. |
| **Hex Dump** | Data ko computer ki base-16 ginti (`00` se `FF`, jaise `89 50 4E 47`) mein dikhana — security experts is se check karte hain ke file PNG hai ya text. | Packet Inspector mein `Hex / ASCII` tab. |
| **Packet Inspector** | Ek magnifying glass panel — table ki kisi bhi line par click karein to us ek packet ka poora X-ray dikhata hai. | `Live Traffic` ke right side wala box. |
| **Anomaly / Traffic Burst** | Jab koi ajeeb ya khatarnak harkat ho — maslan ek hi IP 2 seconds mein bohot zyada packets bhej de (flood/rush). | **Security Alerts** mein `TRAFFIC_BURST` / `PACKET_FLOOD`. |
| **Port Scan** | Jab koi ek IP chori-chhupe check karne ke liye ek hi device ke bohot saare darwazon (Ports 21, 22, 80, 443, 3306...) par ek saath dastak de. (Hackers hamle se pehle yeh karte hain). | Alerts box mein `PORT_SCAN`. |
| **DNS Flood** | Jab koi IP achanak bohot zyada DNS lookups bhej kar network par bojh daale. | Alerts box mein `DNS_FLOOD`. |
| **PCAP / PCAPNG File** | Wireshark ya tcpdump se save ki hui network packet recording file (`.pcap`, `.pcapng`, `.cap`). | **Tools** section mein `PCAP / PCAPNG File Analyzer`. |
| **Demo Sender / Stress Client** | Hamara banaya hua ek safe test tool (`scripts/demo_sender.py` aur **Send Demo** button) jo demo ke liye controlled text, PNG image, burst, aur port scan bhejta hai. | **Send Demo** button aur `scripts/demo_sender.py`. |
| **Traffic Audit Report** | Poore session ka ek saaf suthra printable summary report (kitne packets aaye, kitne encrypted the, kaunsi websites khulin, kaunse alerts aaye). | Capture bar ka **Report** button. |

---

## Part 3: Web Application Ki Har Ek Cheez (Smooth-Scroll + Sticky Navigation)

NetPulse ab ek **smooth single-flow multi-section 3D web application** hai:
- Upar **Sticky Navigation Bar** hamesha screen ke upar rehta hai (`Overview | Live Traffic | Alerts & Intel | Tools | History | Agent & Plans`).
- Aap **two-finger scroll** karke smoothly ek section se doosre section par ja sakte hain (aur active tab khud highlight hota hai), **YA** kisi bhi tab par **click** karke sidha us section par jump kar sakte hain!

### 1. Sticky Navigation Bar & Auth Controls
- **Navigation Tabs (`Overview`, `Live Traffic`, `Alerts & Intel`, `Tools`, `History`, `Agent & Plans`):** Har section par smooth scroll karne aur active section dikhane ke liye (`Alerts & Intel` par red alert count pill bhi dikhta hai).
- **Live WS Connected (Green dot):** Batata hai ke browser server ke saath live juda hai aur packets bina page refresh kiye screen par aa rahe hain.
- **Guide:** Popup kholta hai jisme saare network terms ka short glossary likha hai.
- **Log In / Sign Up / Log Out:** Account banane, login karne (`PBKDF2-HMAC-SHA256` secure password hashing), aur logout karne ke liye. Login ke bina bhi **Guest Mode** mein sab test hota hai.

### 2. Capture & Action Control Strip
- **Idle / Capturing / Sample Badge:** Current capture mode dikhata hai.
- **Interface Dropdown (`Wi-Fi [AUTO]`):** Active Wi-Fi ya network adapter select karta hai.
- **BPF Filter Dropdown (`All Traffic`, `HTTPS (443)`, `DNS (53)`, `HTTP (80)`, `ICMP`, `Custom BPF...`):** Live capture ko specific traffic par focus karne ke liye.
- **Start Capture / Stop Capture:** Live Wi-Fi packets capture start aur stop karne ke liye.
- **Send Demo:** Classroom testing button — ek click par plaintext HTTP packet, valid `64x64` PNG image, 20-packet burst, aur 12-port scan bhejta hai + green toast popup (**Inspect PNG** shortcut ke saath) dikhata hai.
- **Sample:** Purana clear karke 32 built-in sample packets load karta hai.
- **Save:** Current session ko database (`Saved History`) mein save karta hai.
- **Clear:** Screen ke packets, graphs, aur alerts reset karta hai.
- **CSV / JSON / Report:** Data Excel (`CSV`), raw `JSON`, ya printable HTML **Security & Traffic Audit Report** mein export karta hai.

### 3. Section 1 — `Overview` (5 Cards, 2 Graphs & 3D Topology)
1. **5 Summary KPI Cards:**
   - **Packets:** Kul packets aur session span.
   - **Volume:** Total bytes (`B`, `KB`, `MB`) aur speed (`kbps`).
   - **Rate:** Pichle 5 seconds ki rolling speed (`pkt/s`).
   - **HTTPS / TLS:** Kitne packets encrypted hain aur percentage.
   - **Health (`0–100` Score):** Live security health (`Ready`, `Healthy`, `Caution`, `Under Threat`) jo encryption ratio aur alerts ke mutabiq update hota hai.
2. **Traffic Rate (PPS) Line Graph & Protocols Ring Chart:**
   - Left line graph time ke sath traffic speed spikes dikhata hai; right ring chart `HTTPS/TLS`, `TCP`, `UDP`, `DNS`, `ICMP`, aur `Other` ka hissa dikhata hai.
3. **Interactive 3D Network Topology:** *(Unique 3D Feature)*
   - Beech mein aap ka device (**NetPulse Core**) glowing 3D orb ki shakal mein hai aur uske ird-gird live websites/IPs 3D orbit mein ghoomte hain (`Green` = HTTPS Encrypted, `Blue` = TCP/LAN, `Orange` = DNS, `Red` = Alert/Threat).
   - Har live packet par glowing **3D beam** node se node tak udti hui dikhti hai.
   - Mouse/touch se **drag karke 360° ghooma** sakte hain, **`Pause 3D` / `Reset`** use kar sakte hain, aur kisi bhi **3D Node par click** karke sidha `Live Traffic` mein us IP/domain ko filter kar sakte hain!

### 4. Section 2 — `Live Traffic & Inspector`
- **Packet Stream Table:** Columns `#`, `Time`, `Source`, `Destination`, `Protocol`, `Bytes`, `Details`. Upar `All Protocols` dropdown aur `Search` box se turant filter kar sakte hain.
- **Packet Inspector (Right Panel — Kisi Row par Click Karein):**
  - **Encrypted HTTPS/TLS Callout:** Batata hai ke content encrypted/protected hai aur plaintext nahi padha ja sakta (sirf SNI hostname dikh sakta hai).
  - **Headers:** Source/Dest IP, Scope (`LAN / Private` vs `Public` vs `Loopback`), Ports, IPv4/IPv6, TTL, TCP Flags, SNI.
  - **Decoded Image Preview:** Unencrypted image packet (jaise demo PNG) par **asli decoded image thumbnail** screen par render hoti hai!
  - **Summary / Hex & ASCII Tabs:** Readable preview ya classic Wireshark-style Hex + ASCII bytes (encrypted TLS payload bytes safely redacted rehte hain).

### 5. Section 3 — `Alerts & Intel`
- **Security Alerts:** `TRAFFIC_BURST`, `PACKET_FLOOD`, `TRAFFIC_SPIKE`, `PORT_SCAN`, aur `DNS_FLOOD` alerts dikhata hai. Kisi bhi alert IP par click karne se table usi IP par filter ho jati hai.
- **Top Domains:** Observed TLS SNI & DNS hostnames (`github.com`, etc.).
- **Top Sources:** Sab se zyada packets bhejne wale IPs with `LAN / Public` scope badge.
- **Conversations:** Two-way device pairs (`Laptop ⇄ Domain/IP • Encrypted • Packets`) — click karke filter karein.

### 6. Section 4 — `Tools` (All-in-One Network Toolkit)
Saare boxes clean aur khali hain (sirf halka grey example hint `placeholder` likha hai jo type karte hi gayab ho jata hai):
1. **SSL / TLS Certificate Checker:** Website ka HTTPS certificate status, expiry days, TLS version, cipher, aur issuer check karein.
2. **DNS & Reverse Lookup:** Domain se IPv4/IPv6 aur IP se Reverse Hostname (`PTR`) dekhein.
3. **IP Info & CIDR Subnet Calculator:** Single IP ka scope/hex ya CIDR subnet (e.g. `192.168.1.0/24`) ke usable hosts, netmask, aur broadcast calculate karein.
4. **Port Reachability & Latency:** Check karein ke target host ka port open hai ya closed aur latency (`ms`) kitni hai.
5. **Payload Decoder & Hash Lab:** Base64, Hex, URL Encode/Decode aur SHA-256 / MD5 hash banayein.
6. **PCAP / PCAPNG File Analyzer:** Wireshark/tcpdump ki `.pcap`, `.pcapng`, ya `.cap` file upload karke poore NetPulse dashboard mein analyze karein.

### 7. Section 5 & 6 — `History` aur `Agent & Plans`
- **Saved History:** SQLite database (`data/netpulse.db`) mein saved capture sessions — kabhi bhi **Load** ya **Delete** karein.
- **Remote Windows Agent (`scripts/netpulse_agent.py`):** Har logged-in user apni personal **Agent Token** lekar apne Windows PC se live Wi-Fi packets apni online account par stream kar sakta hai.
- **Commercial Plans:** **Starter ($0/mo)** aur **Pro Security ($19/mo)** subscription tiers.
- **Per-User Live Isolation:** Har logged-in user ka Live Monitor, WebSocket stream, Remote Agent feed, aur Saved History 100% alag aur private rehta hai!

---

## Part 4: Class & Sir Ke Saamne Present Karne Ka Asaan Script (Step-by-Step)

1. **Introduction (30 sec):**
   > *"Sir, hamara project **NetPulse** ek real-time 3D network packet sniffer, HTTPS/TLS analyzer, aur all-in-one security toolkit hai."*
2. **3D Topology & Live HTTPS Monitoring (`Overview` → `Live Traffic`):**
   - `Start Capture` click karein aur koi HTTPS site kholein (ya `Send Demo` dabayein).
   > *"Dekhein Sir, 3D Network Topology mein live traffic nodes ke beech udta hua dikh raha hai. `Live Traffic` mein `HTTPS/TLS` packets ke saath `SNI` hostname dikh raha hai, aur Packet Inspector confirm karta hai ke payload **encrypted/protected** hai."*
3. **Send Demo se Image Preview, Hex Dump & Security Alerts:**
   - `Send Demo` dabayein → toast par **`Inspect PNG`** click karein → PNG thumbnail + `Hex / ASCII` tab dikhayein → **`Alerts & Intel`** par `TRAFFIC_BURST` aur `PORT_SCAN` dikhayein.
4. **All-in-One `Tools` + `Report` + Commercial SaaS:**
   - `Tools` mein Subnet Calculator ya SSL Checker dikhayein → **`Report`** button se printable HTML audit report kholein → **Sign Up / Save / History / Agent & Plans** dikha kar wrap up karein.

---

## Part 5: Common Viva Sawal & Jawab

- **Sir:** *"Kya yeh HTTPS passwords padh sakta hai?"*
  **Jawab:** *"Nahi Sir. TLS payload encrypted hota hai; NetPulse sirf public handshake SNI hostname aur traffic patterns analyze karta hai aur payload ko Encrypted mark karta hai."*
- **Sir:** *"Run as Administrator kyun zaroori hai live capture ke liye?"*
  **Jawab:** *"Windows OS normal programs ko Wi-Fi card se raw packets read karne ki permission nahi deta, is liye live capture ke liye Admin rights + Npcap driver chahiye — jabke demo/toolkit/PCAP features bina Admin ke bhi chalte hain."*
- **Sir:** *"Port Scan mein normal browser replies ko false alert se kaise bachaya?"*
  **Jawab:** *"Server replies port 443/80 se ephemeral ports (`> 49152`) par aati hain; hamara detector sirf service ports (`< 49152`) par rapid multi-port probes ko Port Scan maanta hai."*

---

## Part 6: Website Ko Online Live Deploy Karne Ka Asaan Roadmap (Render + Supabase)

NetPulse ab **live cloud hosting** ke liye ready hai (`render.yaml` aur dual SQLite/PostgreSQL [backend/database.py](file:///d:/NetPulse-Project/backend/database.py) configure ho chuke hain):

1. **Important Sachai (Vercel vs Render/Railway):**
   - **Vercel** sirf static frontend (HTML/JS/CSS) aur short serverless APIs ke liye hai — **Vercel par Python FastAPI ke long-running WebSockets (`/ws`) aur live packet stream nahi chal sakte.**
   - Is liye **Option 1 (All-in-One on Render.com + Supabase)** sab se safe aur asaan hai: poora app ek hi Render link par chalta hai aur Supabase par data permanently save hota hai.

2. **Database Permanently Save Karna (Supabase PostgreSQL — Setup Ready!):**
   - **Supabase** par naya alag project **`netpulse`** (`users`, `auth_tokens`, `capture_sessions` tables + Row-Level Security) create ho chuka hai.
   - `backend/database.py` mein dual mode hai: jab **`DATABASE_URL`** environment variable set ho to **Supabase PostgreSQL** use hota hai, warna aap ke laptop par local **SQLite** (`data/netpulse.db`) fallback chalta hai.

3. **Render.com Par 1-Link Live Deploy Karne Ke Steps:**
   1. Project folder ko **GitHub** repo mein push karein (`render.yaml` aur `requirements.txt` saath jayenge).
   2. **Render.com** par **New -> Blueprint** (ya **Web Service**) banayein aur apna GitHub repo select karein (Build: `pip install -r requirements.txt`, Start: `uvicorn app:app --host 0.0.0.0 --port $PORT`).
   3. Render ke **Environment Variables** mein `DATABASE_URL` paste karein (Supabase Dashboard -> **Connect -> Connection string (URI)** se Pooler URI copy karke `[YOUR-PASSWORD]` replace karein).
   4. Deploy complete hote hi aap ka live `https://netpulse-xxxx.onrender.com` URL chal jayega!

4. **Live Cloud Par User Apna Wi-Fi Kaise Dekhega?**
   - Cloud website par har visitor bina kuch install kiye **Sign Up**, **Send Demo**, **Sample**, **Saved History**, **PCAP Analyzer**, aur **Tools** use kar sakta hai.
   - Apne khud ke Windows laptop ka real Wi-Fi monitor karne ke liye user **Agent & Plans** section se apna token lekar apne PC par `python scripts/netpulse_agent.py --server https://aap-ki-website.onrender.com --token <token>` chalayega!
