# KEMTLS-ATM：以 KEM 取代握手簽章的後量子 ATM 協定

[![Python](https://img.shields.io/badge/Python-3.10%2B-brightgreen)](https://www.python.org/)

高等密碼學期末專題。在一個後量子 ATM 交易系統上，實作並比較四種伺服器認證握手：
以 ML-DSA 簽章認證（TLS 1.3 的作法）、以 ML-KEM 隱式認證（KEMTLS），以及兩者在
「ATM 事先持有伺服器公鑰」情境下的變體，量測流量、運算與網路延遲，並做攻擊測試與安全分析。

> ⚠️ 教學／研究用途。測試通過代表「功能測試通過」，**不代表已證明具備安全性**；本實作沒有形式化證明。

- **作者**：洪紹恩（逢甲大學 資通安全碩士學位學程）
- **報告**：[KEMTLS 期末報告（PDF，10 頁）](docs/KEMTLS_report.pdf)
- **影片**：（待補：YouTube 連結）

## 1. 研究目的

後量子簽章比 KEM 大且慢：ML-DSA-65 公鑰 1,952 B、簽章 3,309 B，而 ML-KEM-768 公鑰 1,184 B、密文 1,088 B。
ATM 與銀行主機之間的握手若用簽章認證伺服器，每次連線都要多傳數 KB。本專題要回答：

1. 改用 KEM 認證伺服器（KEMTLS）能省多少握手流量與伺服器運算？
2. ATM 是封閉網路、終端事先知道銀行公鑰（pre-distributed key），此時 KEMTLS-PDK 能再省多少？
3. 換掉簽章後，伺服器何時算「已認證」、前向安全性與攻擊面有什麼改變？

## 2. 參考論文

- **主論文**：P. Schwabe, D. Stebila, T. Wiggers. *Post-Quantum TLS Without Handshake Signatures.* ACM CCS 2020.
  [doi:10.1145/3372297.3423350](https://doi.org/10.1145/3372297.3423350)（完整版：[ePrint 2020/534](https://eprint.iacr.org/2020/534)）
- P. Schwabe, D. Stebila, T. Wiggers. *More Efficient Post-quantum KEMTLS with Pre-distributed Public Keys.* ESORICS 2021.
  [doi:10.1007/978-3-030-88418-5_1](https://doi.org/10.1007/978-3-030-88418-5_1)（免費版：[ePrint 2021/779](https://eprint.iacr.org/2021/779)）
- C. Paquin, D. Stebila, G. Tamvada. *Benchmarking Post-quantum Cryptography in TLS.* PQCrypto 2020.
  [doi:10.1007/978-3-030-44223-1_5](https://doi.org/10.1007/978-3-030-44223-1_5)（網路模擬實驗方法；免費版：[ePrint 2019/1447](https://eprint.iacr.org/2019/1447)）
- NIST FIPS 203（ML-KEM）、FIPS 204（ML-DSA）。

## 3. 系統架構

```
client_mlkem.py (Tkinter GUI) ─▶ atm_client.py ─▶ handshakes.py ◀─ server_mlkem.py ─▶ bank.py
                                       │                ▼                │
                                       └──────────▶ protocol.py ◀────────┘
                                 wire.py：訊息格式（兩端共用）
bench/：效能實驗、網路模擬器、圖表、影片示範      tests/：功能與攻擊測試
```

| 檔案 | 內容 |
|---|---|
| `handshakes.py` | **本專題核心**：四種握手模式的客戶端與伺服器流程 |
| `protocol.py` | 封包框架、HKDF 金鑰推導、ML-KEM/ML-DSA 包裝、伺服器長期金鑰、AES-256-GCM 通道（含 ServerFinished 延遲驗證） |
| `server_mlkem.py` / `atm_client.py` / `client_mlkem.py` / `bank.py` / `wire.py` | ATM 應用（沿用前作 quantumATM，改接新握手） |
| `tests/test_handshakes.py` | 四種模式的冒充、竄改、重放測試 |
| `bench/run_bench.py` | 效能實驗；`bench/link_emulator.py` 網路模擬；`bench/plot_results.py` 畫圖；`bench/demo.py` 四種握手與攻擊示範；`bench/demo_forward_secrecy.py` 前向安全情境 |

## 4. 方法：四種握手

符號：`ek_e/dk_e` 客戶端臨時 ML-KEM 金鑰對、`pk_S` 伺服器長期公鑰、`th` 握手內容雜湊（SHA-384）、
`F` = HMAC-SHA384 Finished。所有模式之後都進入同一個 AES-256-GCM 通道（每則訊息一把金鑰的棘輪＋序號）。

| 模式 | 伺服器如何證明身分 | 訊息流 | 長期金鑰 |
|---|---|---|---|
| **A** `sig` | ML-DSA-65 簽 `th` | C→S `HELLO(ek_e)`；S→C `ct_e ‖ pk_sig ‖ Sig` | ML-DSA-65 |
| **A'** `sig-pdk` | 同上，但 ATM 已有 `pk_sig`，伺服器不傳 | S→C `ct_e ‖ Sig` | ML-DSA-65 |
| **B** `kemtls` | 只有持有 `sk_kem` 才能解出 `ss_S`（隱式），ServerFinished（顯式） | C→S `HELLO`；S→C `ct_e ‖ pk_kem`；C→S `ct_S ‖ CF`＋第一筆資料；S→C `SF` | ML-KEM-768 |
| **C** `kemtls-pdk` | ATM 一開始就封裝給已知的 `pk_kem`，伺服器回 `SF` | C→S `HELLO ‖ ct_S`；S→C `ct_e ‖ SF` | ML-KEM-768 |

金鑰推導：A/A' 為 `HKDF(ss_e, salt=th)`；B 為 `HKDF(ss_e ‖ ss_S, salt=th2)`，C 為 `HKDF(ss_S ‖ ss_e, salt=th)`，
由同一次輸出切出 Finished 金鑰與兩個方向的通道鏈金鑰。詳細流程見 `handshakes.py` 檔頭。

ATM 端以 TOFU 釘選伺服器公鑰（`known_servers.json`）：第一次用 A 或 B 連線並比對指紋，之後 A'/C 直接用存下的公鑰。

### 與論文的差異（誠實揭露）

- **金鑰排程簡化**：論文沿用 TLS 1.3 的多階段 HKDF（HS → AHS → MS）；本實作用一次 HKDF 把兩個共享秘密串接後推導。
- **憑證未加密**：KEMTLS 用臨時金鑰先加密伺服器憑證；本實作的 `pk_kem` 以明文傳送（不影響認證，但失去伺服器身分隱私）。
- **無憑證鏈**：以公鑰釘選取代 CA 簽發的憑證，所以「CA 簽章仍要驗證」這部分成本不在比較範圍內。
- **非 TLS 實作**：自訂的框架與通道，不是修改 Rustls；不支援協商、0-RTT 或客戶端認證。
- **參數**：論文量測 NIST Level 1（Kyber-512、Dilithium II 等）；本專題用 Level 3（ML-KEM-768、ML-DSA-65），沿用前作設定。

## 5. 安裝與執行

需要 Python 3.10+（`cryptography` ≥ 48 才內建 ML-KEM / ML-DSA）。

```bash
pip install -r requirements.txt               # cryptography
pip install -r requirements-bench.txt         # matplotlib（只有畫圖需要）

python server_mlkem.py                         # 伺服器，同時支援四種模式
python client_mlkem.py --mode kemtls           # GUI 客戶端；--mode sig | sig-pdk | kemtls | kemtls-pdk
```

`sig-pdk` / `kemtls-pdk` 需要事先保存的公鑰：先用 `sig`（或 `kemtls`）連線一次並確認指紋，
再改用對應的 PDK 模式。示範帳戶：1001 / PIN 1234（100,000 元）、1002 / PIN 5678（50,000 元）。

## 6. 測試與驗證

```bash
python -m unittest discover -v tests          # 全部測試（GUI 測試需要 Tkinter 與顯示器，否則自動略過）
python bench/demo.py                           # 影片示範：四種握手＋兩種攻擊
python bench/demo_forward_secrecy.py           # KEMTLS 第一則訊息的前向安全弱點
python bench/run_bench.py                      # 完整實驗（約 4 分鐘）；--quick 約 15 秒
python bench/plot_results.py                   # 產生 results/fig_*.png
```

| 測試 | 檢查內容 | 預期結果 |
|---|---|---|
| `ModeTest` | 四種模式都能握手、雙方金鑰一致、完成登入與查詢；KEMTLS 在收到 SF 前 `server_authenticated == False` | 通過 |
| `ImpersonationTest` | 冒充者持有真伺服器的**公鑰**但沒有私鑰 | A/A'：簽章驗證失敗；B：SF 驗證失敗，且冒充者解不開客戶端已送出的資料；C：SF 驗證失敗 |
| `TamperTest` | 四種模式共 10 則握手訊息，每則挑 5 個位置各翻轉 1 個位元，共 50 個子案例 | 全部中斷連線 |
| `TamperTest` | 錄下整段客戶端流量，重放給新的伺服器連線 | 伺服器拒絕（金鑰不同，CF 或資料解密失敗） |
| `test_e2e.py` | 前作的交易、輸入驗證、PIN 鎖定、封包竄改／重放、並發、逾時、連線上限 | 通過 |

作者在 Windows 上的完整測試輸出見 [`results/test_log.txt`](results/test_log.txt)，兩支示範程式的輸出見 [`results/demo_log.txt`](results/demo_log.txt)。

## 7. 實驗結果

執行環境：Windows 11、AMD Ryzen 系列處理器（16 邏輯核心）、Python 3.13.3、cryptography 51.0.1、OpenSSL 4.1.1
（完整紀錄見 `results/env.txt`）。換一台機器，運算時間會不同；握手大小則固定不變。

**7.1 密碼原語**（`results/primitives.csv`，各 2,000 次）

| 運算 | 中位數 (µs) | p95 (µs) |
|---|---|---|
| ML-KEM-768 keygen | 190.5 | 299.2 |
| ML-KEM-768 encaps | 50.9 | 54.9 |
| ML-KEM-768 decaps | 75.7 | 81.0 |
| ML-DSA-65 sign | 262.0 | 742.1 |
| ML-DSA-65 verify | 90.1 | 127.2 |

**7.2 握手流量與計算時間**（`results/handshake.csv`，各 1,000 次，四種模式每輪隨機順序交錯量測；圖 `results/fig_handshake.png`）

計算時間（報告稱為「握手活動時間」）= 經過時間 − 等待接收的時間。Windows 的執行緒 CPU 計時器約 15.6 ms 才更新一次，量不到不足 1 ms 的握手，
所以不用 CPU 時間（`env.txt` 的 `handshake_timer active`；在 Linux/macOS 上執行時則量執行緒 CPU 時間）。

| 模式 | C→S (B) | S→C (B) | 總計 (B) | 伺服器計算時間 中位數 / p95 (µs) | 客戶端計算時間 中位數 / p95 (µs) |
|---|---|---|---|---|---|
| A sig | 1,222 | 6,353 | **7,575** | 601.1 / 1136.0 | 599.0 / 838.2 |
| A' sig-pdk | 1,222 | 4,401 | **5,623** | 578.5 / 1084.1 | 614.7 / 837.7 |
| B kemtls | 2,362 | 2,328 | **4,690** | 484.1 / 761.3 | 669.9 / 963.6 |
| C kemtls-pdk | 2,310 | 1,140 | **3,450** | 376.6 / 517.8 | 604.7 / 913.0 |

![handshake](results/fig_handshake.png)

**7.3 模擬網路下到第一筆回應的時間**（`results/network.csv`，每格 20 次中位數；下表 RTT = 50 ms，單位 ms；圖 `results/fig_network.png`）

| 頻寬 | A sig | A' sig-pdk | B kemtls | C kemtls-pdk |
|---|---|---|---|---|
| 1 Mbps | 166.56 | 150.92 | 142.54 | 133.2 |
| 10 Mbps | 111.51 | 109.79 | 108.97 | 108.25 |
| 100 Mbps | 105.72 | 105.74 | 105.94 | 105.99 |

![network](results/fig_network.png)

**觀察**

1. **流量**：KEMTLS 比簽章版少 38.1%（7,575 → 4,690 B）；PDK 情境下 KEMTLS-PDK 比 sig-pdk 少 38.6%（5,623 → 3,450 B），比原本的 sig 少 54.5%。
   方向也不同：簽章版的大頭是伺服器送出的公鑰＋簽章，KEMTLS 則把一部分改由客戶端送（`ct_S`）。
2. **伺服器運算**：只看密碼原語，伺服器從「封裝＋簽章」（312.9 µs）換成「封裝＋解封裝」（126.6 µs）可省 59.5%；
   但整個握手實測只省 19.5%（KEMTLS）與 37.3%（KEMTLS-PDK；與 sig-pdk 相比為 34.9%），因為框架、HKDF、雜湊等協定開銷約 250–360 µs，稀釋了差距。
   簽章版的 p95 也明顯較高（1,136 µs，KEMTLS-PDK 為 518 µs），因為 ML-DSA 簽章採拒絕取樣，每次耗時不固定。
3. **客戶端運算**：KEMTLS 比簽章版多 11.8%（599.0 → 669.9 µs），KEMTLS-PDK 則幾乎相同（+1.0%）。只看原語，KEMTLS 客戶端其實較省
   （以封裝取代驗章），多出的時間來自協定層：多一則訊息、兩個 Finished 與額外的雜湊。
4. **延遲**：四種模式都在第 2 個來回拿到第一筆回應（KEMTLS 的客戶端在第 2 趟就送出資料），所以差異只來自傳輸時間。
   1 Mbps 時 KEMTLS 比 sig 快 23–25 ms、KEMTLS-PDK 快 32–34 ms，與 RTT 無關，也和「少傳的位元組 ÷ 頻寬」的理論值（23.1、33.0 ms）相符；
   10 Mbps 時最多差 3.7 ms，100 Mbps 時四種相差不到 0.6 ms，沒有實質差異。
   註：模擬器不延遲 TCP 三向交握，真實網路上四種模式都要再多 1 個 RTT，不影響彼此的差距。
5. 結論：KEMTLS 的好處主要在**頻寬受限**的鏈路與**伺服器運算量**，在高速網路上延遲差異可以忽略。
   論文的數字包含憑證鏈且參數等級不同，兩者的比例不能直接比較。

## 8. 安全分析摘要

對照論文 Theorem 4.1 的假設逐項論證（**論證，不是證明**；本實作的金鑰排程與論文不同，論文的證明不能直接套用）。

| 性質 | A `sig` / A' | B `kemtls` | C `kemtls-pdk` |
|---|---|---|---|
| 伺服器認證依據 | ML-DSA 的 EUF-CMA ＋ 公鑰釘選 | ML-KEM 的 IND-CCA：沒有 `sk_kem` 算不出 `ss_S` | 同 B |
| 何時算已認證 | 收到並驗證簽章後（1 RTT） | 送出 CF 時只有**隱式**認證；收到 SF 才是**顯式**認證 | 收到伺服器第一個回應時即顯式認證 |
| 前向安全（被動竊聽，長期私鑰日後外洩） | 有：會話金鑰只來自臨時 `ss_e` | 有：攻擊者可算出 `ss_S`，但缺 `ss_e` | 有：同 B |
| 前向安全（**主動攻擊**，第一則訊息） | 有：先驗簽章才送資料 | **無**：收到 SF 前送出的資料，日後私鑰外洩時會被解開 | 有：先驗 SF 才送資料 |
| 握手訊息竄改／模式降級 | 簽章涵蓋 `th`（含 mode 位元組） | CF/SF 涵蓋 `th2` | SF 涵蓋 `th` |
| 重放 | 每次連線新的 `ek_e` → 新金鑰；通道有序號 | 同左；重放的 CF 無法通過 | 同左 |

論文假設對照：長期 KEM 需 IND-CCA（ML-KEM 經 FO 轉換，FIPS 203 宣稱 IND-CCA2）✓；臨時 KEM 需 IND-1CCA（IND-CCA 已涵蓋）✓；
HKDF 為 PRF、HMAC 為安全 MAC、SHA-384 抗碰撞 ✓（標準假設）。論文的證明是古典模型、非緊緻（tightness loss），量子安全只提到可能以 lifting 推得、未證明。

**KEMTLS 的隱式認證窗口**：模式 B 中 ATM 在收到 SF 前就送出登入訊息（含 PIN）。當下冒充者讀不到內容——該訊息的金鑰依賴 `ss_S`，
只有真伺服器解得開（`test_kemtls_impostor_fails_server_finished_and_cannot_read_data` 驗證冒充者解不開）；
但在收到 SF 之前，ATM 無法確定對方「在線且是真伺服器」。若應用不能接受，可在送出 PIN 前先呼叫
`channel.verify_server_finished()`，代價是多等 1 個 RTT；或改用模式 C。

**這個窗口也沒有完整的前向安全**：主動攻擊者冒充伺服器時知道自己產生的 `ss_e`，只缺 `ss_S`。它錄下封包後，日後若取得伺服器的 KEM 私鑰，
就能補算 `ss_S` 並解出 PIN。`python bench/demo_forward_secrecy.py` 重現此情境：模式 B 會被解開，先驗 SF 或改用模式 C 則不會。
這與論文一致（SF 之前的客戶端金鑰只有較弱的前向安全），所以 ATM 建議採用模式 C。

**其他**：Python 無法保證臨時私鑰在記憶體中被清除；TOFU 首次連線若遭中間人，釘選的就是攻擊者公鑰（需人工比對指紋）。

## 9. 限制

- 單機量測，網路以使用者空間模擬器加入延遲與頻寬限制，**不模擬封包遺失**（KEMTLS 論文用 Linux netem，也是在 0% 遺失率下量測；Paquin 等人另測了 0–20%）。
- 只認證伺服器；ATM 端靠帳號＋PIN。沒有 HSM，私鑰種子存在檔案中。
- Python 協定層未做側通道防護；密碼原語本身是 `cryptography` 的 C 實作。
- KEMTLS 的伺服器公鑰以明文傳送、無憑證鏈與撤銷機制；PDK 模式更換伺服器金鑰需重新佈建所有 ATM。
- 無形式化安全證明；第 8 節是依論文定理所做的論證，測試只代表功能測試通過。

## 10. 本人貢獻與 AI 使用聲明

**前作與本次工作**：本專題沿用 [quantumATM](https://github.com/Sirius060/quantumATM) 的帳務邏輯、圖形介面、AES-GCM 通道、金鑰鏈及部分測試（`test_e2e.py`、`test_gui.py`），並將其簽章握手改寫為模式 A。本次新增：

- `handshakes.py`：A'、B（KEMTLS）、C（KEMTLS-PDK）三種握手，並讓同一伺服器同時支援四種模式。
- `protocol.py`：改用 `cryptography` 內建的 ML-KEM-768／ML-DSA-65（前作使用純 Python 套件），伺服器同時持有簽章與 KEM 長期金鑰，通道支援延後驗證 ServerFinished。
- `tests/test_handshakes.py`：冒充、竄改、重放與認證狀態的測試。
- `bench/`：效能實驗、網路模擬器、繪圖與示範程式；`results/`：實驗數據與測試紀錄。

**作者與 AI 的分工**：本人負責選定題目、確認協定設計、執行實驗、解讀結果及撰寫報告。Anthropic Claude 協助討論選題、撰寫程式與測試、整理文獻、草擬報告初稿與影片講稿，以及校訂文字和版面。OpenAI ChatGPT 協助核對參考文獻。第 7 節的量測數據由本人在自己的電腦上執行本專案的程式取得（環境見 `results/env.txt`）。
