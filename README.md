# QRHMP - Quantum-Resistant Hybrid Messaging

شات بين Server وClient بتبادل مفاتيح هجين (ML-KEM-768 + X25519) وتشفير AES-256-GCM.

## التشغيل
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
5. to simulate the attacks open powershell
.\venv\Scripts\python.exe attack_demo.py
.\venv\Scripts\python.exe attack_confidentiality.py
