# 権利確認・変更管理

Build 3 の QA に追加。アプリ、署名処理、配信先に変更なし。
初期記録は b62ff9a の構成と本変更のテスト呼び出し。既存の権利を承認した記録ではない。

## PR・署名前

git add 後のクリーンなチェックアウトで python3 -B tests/test_public.py を実行。
Git 管理ファイルの作業ツリーを比較する。監査自身と SOURCE-SHA256SUMS は比較対象外。
テストや設定だけの変更も含め、変更は一度停止。依存・素材に影響しない変更は差分確認でよい。
監査コード・台帳・検査呼び出し自体の変更は独立した担当者がレビューする。
外部通信・追加パッケージ不要。Git 未管理ファイル、ビルド中の取得物、実機バイナリは対象外。

1. python3 -B tests/rights_gate.py --inventory > /tmp/camera-rights.json
2. diff -u tests/rights-baseline.json /tmp/camera-rights.json とコード差分を確認。
   パッケージ、バイナリ、素材、流用コードは原典・バージョン・ライセンス・改変・通知義務・商用条件を確認。
   GPL 系などの表記は要調査。表示だけで可否を決めない。CI 専用とアプリ同梱を区別する。
   新しい依存方式を採用するときは解析対象も追加する。ファイル一覧は完全なバイナリ SBOM ではない。
3. 確認後にのみ台帳を差し替え、既存の SOURCE-SHA256SUMS も再作成し、差分と共にレビューへ。
   CI で自動承認しない。公開リポジトリに契約書・個人情報・鍵を入れない。

## 販売審査前に別途実行

python3 -B tests/rights_gate.py --commercial
tests/rights-review.json の各項目に reviewer（担当識別子）、date、evidence（非機密の記録番号）を記入。
icon は素材と制作経緯、source は AI 生成・第三者コードの出所、notices は必要な表示と同梱物、
name_and_patents は名称・特許の確認記録、distributed_binary は最終配布物の含有物とハッシュを確認。
baseline_sha256 は確認した rights-baseline.json の SHA-256。構成変更後は再確認。
記入有無と台帳の一致のみ検査する。証跡の内容と対象バイナリとの一致は人が確認する。
TestFlight には販売用判定を適用しない。
