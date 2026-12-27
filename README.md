# SilentSea

SilentSea a-Shell ke liye Python helper hai. iPhone par a-Shell khol kar
repository ki `silentsea.py` file chalao:

```sh
python3 silentsea.py
```

Menu se pip status, device pairing ki rehnumai, App ID format check aur IPA
ki maloomat dekh sakte ho. Commands seedha bhi chala sakte ho:

```sh
python3 silentsea.py pip
python3 silentsea.py pairing
python3 silentsea.py app-id com.meraapp.ios
python3 silentsea.py ipa-info meraapp.ipa
python3 silentsea.py sign
```

## Zaroori iOS pabandiyan

- a-Shell iOS sandbox mein chalta hai. Woh iPhone ki USB/Wi-Fi pairing ya
  Xcode pairing records ko access nahi kar sakta; pairing Mac par Finder ya
  Xcode se karni hoti hai.
- Apple ID password yahan enter ya save nahi hota. App ID aur provisioning
  profile Apple Developer account se bante hain.
- IPA ko sign karna a-Shell ke andar mumkin nahi: iOS app ko Apple ki signing
  tools, certificate aur provisioning profile chahiye. Is project ka `sign`
  command is pabandi ko saaf batata hai; jhoota successful sign nahi dikhata.
- a-Shell mein `pip` sirf tab chalega jab installed Python environment mein
  pip ho. iOS par native extensions wali har package install nahi hoti.

Signed IPA ke liye macOS par Xcode ka **Archive > Distribute App** istemal
karo. Apna Apple ID password, certificate private key ya provisioning profile
is repository mein kabhi commit na karo.
