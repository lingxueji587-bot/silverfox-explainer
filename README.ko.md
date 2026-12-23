# silverfox-explainer (한국어)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md)

한 페이지로 보는 **SilverFox / ValleyRAT 로더 체인 해부도**: 8단계, 브라우저에서 바로 실행되는 바이트 단위 디코더 7개, 실제 샘플 바이트 내장, 완전 오프라인.

아무 브라우저에서 **[docs/index.html](docs/index.html)** 를 열면 됩니다 — 서버도, 네트워크도, 의존성도 필요 없습니다.

## 페이지 구성

왼쪽에서 단계를 고르면 패널에 설명과 함께 (해당되는 경우) 16진수 샘플을 편집해 디코더를 다시 실행할 수 있습니다.

| # | 단계 | 디코더 / 증거 |
|---|---|---|
| 1 | 전달 체인(SEO 사칭 → zip → `dpr8q2.exe`) | 증거 목록: 도메인, OSS 경로, 해시 |
| 2 | `dpr8q2.exe` 호스트 꼬리(marker + 5,640 B) | RC4, ASCII 키 `NYGpuKKiU7?[0kt` |
| 3 | 이미지 캐리어 `t3t.jpg` → `image.png` → `image.dll` | 마지막 5 B `[u32 offset][u8 key]`, 롤링 XOR |
| 4 | 문자열 테이블 `f.dat`(879 B) | DWORD 체인 XOR → OSS URL, 파일 이름, 경로 |
| 5 | 엔드포인트 목록 `gp.dat`(1,593 B) | RC4, 스트라이드 `0xFF` 의 URL 슬롯 6개 |
| 6 | `HKCU\Software\Micrkusite\ehost…ehost5` | `[u32 len][XOR(url, KEY32)]` |
| 7 | `/tad` 응답(768 B) | 본문 XOR32, 마지막 64 B Ed25519 서명 |
| 8 | Edge 프레임(`hx ` 헤더, 15 B) | `((b ^ 0xFC) + 0x31) & 0xFF`, 재인코딩 왕복 확인 |

단계 아래에는 증거 섹션: 드라이버/서비스(`TCLService` → `ranchserv.jpg`), IOCTL 9개, 예약 작업, Run 키, `Micrkusite` 값, AV 대상 목록 수, 피해자 수(집계만).

## 빠른 시작

```bash
# 바로 열기
start docs\index.html            # 또는 파일 관리자에서 클릭

# tools/build.py 나 app/* 를 수정한 뒤 재생성
python tools/build.py
python tools/build.py --check    # CI 와 동일한 최신성 검사

# 테스트
node --test tests/decoders.test.mjs                # 실제 샘플 바이트로 디코더 테스트 12개
python -m unittest discover -s tests   # 빌드 / 스키마 / 단일 파일 검사
```

## 저장소 구성

| 경로 | 설명 |
|---|---|
| `docs/index.html` | 생성된 단일 파일 페이지(데이터와 디코더 모두 인라인) |
| `app/decoders.js` | 순수 디코더 라이브러리(브라우저 전역 + CommonJS) |
| `app/explain.js` | 페이지 로직: 탐색, 16진수 입력, 결과 표시 |
| `tools/build.py` | 단계 정의 + HTML 템플릿 → `data/chain.json`, `docs/index.html` 출력 |
| `data/samples.json` | 실험 샘플에서 추출한 실제 바이트(16진수) |
| `data/chain.json` | 생성된 단계 메타데이터(커밋됨) |
| `tests/decoders.test.mjs` | Node 테스트: RC4 벡터, SHA-256 대 `node:crypto`, 모든 디코더 |
| `tests/test_build.py` | Python 테스트: `--check`, 스키마, 단일 파일, 디코더 이름 |

## 샘플

`data/samples.json` 에는 디코더가 필요로 하는 바이트 조각만 들어 있습니다: 호스트 꼬리 96 B 암호문 헤드, 각 이미지 레이어 64 B 헤드, 전체 879 B `f.dat`, 전체 1,593 B `gp_test.bin`, 전체 768 B `/tad` 응답, 그리고 `ehost` / Edge 형식 샘플. PE 바이너리는 없으며 피해자 IP 도 공개하지 않습니다.

구성 샘플(분석 중 문서화된 형식으로 생성)은 페이지에 그렇게 표시되어 있습니다: `ehost`, Edge 프레임, `gp_test.bin`(랩 재구성 샘플).

## 범위

- 방어적 분석 / 교육 자료. 디코더는 바이트만 파싱하고 네트워크에 접속하지 않습니다.
- 페이지는 자체 완결: 외부 스크립트, 폰트, 스타일시트, 이미지 없음.
- 일부 증거 항목(지속성, 피해자 통계)은 SilverFox 인수인계 문서에서 온 것이며 이 저장소에서 재검증하지 않았습니다.

관련 저장소: `silverfox`(규칙 + 추출기), `carrier-carve`(범용 캐리어 디코더), `unpackflow`(체인 편성), `silverfox-campaign`(데이터셋 + 대시보드), `byovd-guard`(BYOVD 점검).

## 라이선스

Apache-2.0 — [LICENSE](LICENSE).
