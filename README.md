# SilentSea

SilentSea a-Shell ke liye nayi Python implementation hai. Iska code BariStore
se copy nahi kiya gaya. Target iOS 27+ aur free Apple ID workflow hai.

## Abhi ki halat

- `silentsea.py`: pip, App ID format aur IPA metadata ke helper commands.
- `silentsea/ui.py` aur `silentsea/web/index.html`: localhost-only mobile UI,
  a-Shell ke `internalbrowser` mein khulti hai.
- `silentsea/pairing/`: SilentSea ka apna mDNS host, pair-setup exchange,
  SRP/TLV8/OPACK aur Ed25519/ChaCha cryptography.
- Pairing ko iOS 27+ physical iPhone par abhi validate nahi kiya. a-Shell mein
  `cryptography` (Ed25519 aur ChaCha20-Poly1305) hona chahiye; PiP aur Local
  Network permissions bhi device par test honi baqi hain.
- Apple ID sign-in, provisioning, IPA signing aur app installation abhi
  implement nahi hain.

## Chalao

a-Shell mein yeh ek hi command chalain (git ki zaroorat nahi):

```sh
curl -fsSL https://raw.githubusercontent.com/starlight11ee-sudo/SilentSeaIos/main/install.sh | sh
```

Install ke baad:

```sh
cd ~/Documents/SilentSeaIos
python3 silentsea.py
```

Ya seedha:

```sh
silentsea
```

`git` command available na ho ya repo clone message aaye, to pehla
`curl` install command use karein. Git clone required nahi hai.

Yeh local UI khol kar terminal command ko chalta rakhegi. Band karne ke liye
a-Shell terminal mein `Ctrl-C` dabao. `python3 silentsea.py ui` bhi wahi UI
kholega. UI sirf isi device ke `127.0.0.1` par sunti hai aur temporary
session token use karti hai.

Commands:

```sh
python3 silentsea.py pip
python3 silentsea.py app-id com.meraapp.ios
python3 silentsea.py ipa-info meraapp.ipa
```

UI ke **Tools** tab mein App ID format check, IPA metadata read aur user ki
tasdeeq ke baad pip package install kiya ja sakta hai. Pairing aur signing tabs
abhi progress/status dikhate hain; woh actions abhi chalate nahi.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Apna Apple ID password, verification code, certificate private key ya session
token chat mein ya repository mein share/commit na karo.
