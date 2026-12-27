# SilentSea

SilentSea a-Shell ke liye nayi Python implementation hai. Iska code BariStore
se copy nahi kiya gaya. Target iOS 27+ aur free Apple ID workflow hai.

## Abhi ki halat

- `silentsea.py`: pip, App ID format aur IPA metadata ke helper commands.
- `silentsea/pairing/`: TLV8 aur SRP pairing ke independent protocol primitives.
- Abhi direct iPhone pairing, Apple ID sign-in, provisioning, IPA signing aur
  installation ka end-to-end flow tayyar nahi. In features ko complete aur
  device par test kiye baghair supported nahi kaha jayega.

## Chalao

```sh
python3 silentsea.py
```

Commands:

```sh
python3 silentsea.py pip
python3 silentsea.py app-id com.meraapp.ios
python3 silentsea.py ipa-info meraapp.ipa
```

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Apna Apple ID password, verification code, certificate private key ya session
token chat mein ya repository mein share/commit na karo.
