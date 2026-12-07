# 삼성물산 P5 FAB1 자재 입고검사 (Cloudflare Workers)

관리자가 발급한 계정으로 로그인해 PC와 휴대폰에서 자재 입고검사를 신청하고, 시간대별 검사내역으로 확인하는 웹앱입니다.

## 폴더 구성

```
wrangler.jsonc      Cloudflare 설정 (Worker 이름: p5-inspection)
package.json
src/worker.js       서버 (API)
public/index.html   화면
public/manifest.json, public/icon.svg   휴대폰 홈 화면 아이콘
```

## 설정 순서

1. **Upstash 저장소 만들기**
   console.upstash.com에 가입한 뒤 [Create Database]를 눌러 무료(Free) 플랜으로 Redis를 만듭니다. 지역은 Tokyo 등 한국과 가까운 곳으로 고르세요.
   만든 저장소 화면의 REST API 항목에서 `UPSTASH_REDIS_REST_URL`과 `UPSTASH_REDIS_REST_TOKEN` 값을 복사해 둡니다.
2. **GitHub에 올리기**
   새 저장소(예: p5-inspection)를 만들고, 이 폴더의 파일과 폴더(src, public 포함)를 구조 그대로 올립니다.
3. **Cloudflare에서 가져오기**
   dash.cloudflare.com → Workers & Pages → Create application → Import a repository → GitHub 연결 → 저장소 선택.
   프로젝트 이름은 반드시 `p5-inspection`으로 둡니다. Build command는 비워 두고, Deploy command는 기본값 `npx wrangler deploy`를 그대로 둔 채 Save and Deploy를 누릅니다.
4. **저장소 접속 정보 넣기**
   만든 Worker → Settings → Variables and Secrets → Add에서 Type을 Secret으로 고르고, 다음 두 값을 넣은 뒤 Deploy를 누릅니다.
   - `UPSTASH_REDIS_REST_URL`
   - `UPSTASH_REDIS_REST_TOKEN`
5. **접속**
   `https://p5-inspection.<내 계정 하위 도메인>.workers.dev`로 접속해 아이디 `admin`, 비밀번호 `1234`로 로그인한 뒤, 바로 [설정 > 비밀번호 변경]에서 비밀번호를 바꿉니다.

이후 GitHub 저장소의 파일을 고치면 Cloudflare가 자동으로 다시 배포합니다.

## 무료 플랜 한도

- Cloudflare Workers: 요청 하루 10만 회 (매일 자정 UTC에 다시 채워짐)
- Upstash Redis: 명령 월 50만 회, 데이터 256MB
- 화면을 15분 동안 조작하지 않으면 자동 새로고침이 멈춰서 사용량이 크게 줄어듭니다.

## 권한

| 기능 | 사용자 | 관리자 |
|---|---|---|
| 검사내역 보기, 검사신청 | O | O |
| 검사신청 업체명 | 계정 아이디로 고정 | 직접 입력 |
| 내 신청 수정·취소 | [내 신청]에서 요청 → 검사담당자 승인 후 반영 | 신청 카드의 [수정/취소]로 바로 반영 |
| [수정/취소] 탭 | 변경 알림 확인 | 승인 요청 처리 + 변경 알림 |
| 검사담당자 지정 | X | O |
| [계정 관리]: 계정 생성·삭제, 권한 변경, 아이디/비밀번호 보기 | X | O |

## 계정 규칙

- 아이디는 한글·영문·숫자 2~20자이며 검사신청의 업체명으로 쓰입니다. 영문 대소문자는 구분하지 않습니다.
- 비밀번호는 숫자 4자리이며, 5번 틀리면 30분 동안 잠깁니다.
- 비밀번호를 바꾸면 그 계정으로 로그인된 모든 기기가 로그아웃됩니다.
- 관리자가 비밀번호를 볼 수 있도록 비밀번호 원문도 저장소에 저장됩니다.
