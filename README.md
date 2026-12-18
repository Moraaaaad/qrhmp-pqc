# QRHMP - Quantum-Resistant Hybrid Messaging

شات بين Server وClient بتبادل مفاتيح هجين (ML-KEM-768 + X25519) وتشفير AES-256-GCM.

## التشغيل
1. فك الضغط، وفي VS Code اختار File > Open Folder وافتح فولدر QRHMP (اللي جواه server.py).
2. افتح Terminal > New Terminal واكتب كل أمر لوحده:

```
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe server.py
```

3. افتح Terminal تاني (علامة +) واكتب:

```
.\venv\Scripts\python.exe client.py
```

4. اكتب رسالة في أي ناحية ودوس Enter. للخروج اكتب exit.

