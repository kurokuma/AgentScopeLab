# Kubernetes の別環境分析

`offline-analysis.yaml` は伏字済み `http/traffic.parquet` だけを処理する、ネットワークを遮断した分析ジョブです。

対象クラスターに移す際は、承認済みのイメージを指定し、`agentscope-analysis` 名前空間の `observations` PVC に `traffic.parquet` を格納します。ローカルイメージを使えるクラスターでは `agentscope-lab-api:local` を各実行ノードに用意します。CNI が NetworkPolicy を適用することを確認してください。

クラスターの変更を許可された運用時に適用します。この作業では Kubernetes・クラウドにデプロイしていません。やられサイト本体の Kubernetes 配備は、ストレージと信頼境界を含む別環境の設計事項です。
