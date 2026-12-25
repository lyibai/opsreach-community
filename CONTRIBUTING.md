# 参与贡献 / Contributing

1. 较大的改动先提 Issue 讨论。安全问题按 [SECURITY.md](SECURITY.md) 私下报告。
2. 改完运行 `./build.sh relay linux && cd server && python -m pytest -q tests`。
3. 只引入 MIT / BSD / ISC / Apache-2.0 等宽松许可的依赖，并更新 [THIRD_PARTY.md](THIRD_PARTY.md)。
4. 修改界面文字要同时补 `server/app/lang/en.json`；新增功能要同时改 `server/app/help/zh.md` 和 `en.md`。
5. 首次提交 PR 要签署 [贡献者许可协议](CLA.md)：在 PR 里发一句评论即可。没有签署的 PR 不会合并。

**English**: open an issue before large changes, run the tests above, use only permissively licensed dependencies, and sign the [CLA](CLA.md) by commenting on your first pull request. Unsigned pull requests cannot be merged.
