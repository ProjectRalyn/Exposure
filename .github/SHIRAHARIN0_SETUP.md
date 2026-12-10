# ShirahaRin0 GitHub App 配置

审查 bot 用 GitHub App 身份发布，而不是 `github-actions[bot]`。这样有独立的名字和头像。

> 注意：GitHub App 的登录名是 `<slug>[bot]`，slug 由 App 名自动转小写（如 `ShirahaRin0` → `shiraharin0[bot]`）。显示名和头像可自定义。

## 1. 创建 App

1. 打开 <https://github.com/settings/apps/new>
2. **GitHub App name**: `ShirahaRin0`（若被占用，换一个唯一名字）
3. **Homepage URL**: `https://github.com/ProjectRalyn/Exposure`
4. **Webhook**: 取消勾选 **Active**（我们用 Actions 触发，不用 webhook）
5. **Repository permissions**:
   - `Contents`: Read
   - `Pull requests`: Read and write
   - `Issues`: Read and write
   - `Metadata`: Read（自动带上）
6. **Where can this GitHub App be installed?** 选 **Only on this account**
7. 点 **Create GitHub App**
8. 记下 **App ID**（页面顶部）

## 2. 生成私钥

1. 在 App 页面拉到 **Private keys** → **Generate a private key**
2. 会下载一个 `.pem` 文件（只此一次，妥善保存）

## 3. 安装到仓库

1. App 页面左侧 **Install App** → 选 `ProjectRalyn` 账号
2. 选择 **Only select repositories** → `Exposure` → **Install**

## 4. 配置仓库变量/密钥

在 `https://github.com/ProjectRalyn/Exposure/settings/variables` 和 `.../secrets/actions`：

- **Variable** `SHIRAHARIN0_APP_ID` = 第 1 步的 App ID
- **Secret** `SHIRAHARIN0_PRIVATE_KEY` = `.pem` 文件的完整内容

```bash
# 也可以用 gh CLI：
gh variable set SHIRAHARIN0_APP_ID --body "<APP_ID>" --repo ProjectRalyn/Exposure
gh secret set SHIRAHARIN0_PRIVATE_KEY --repo ProjectRalyn/Exposure < path/to/private-key.pem
```

## 5. 头像

App 页面 **Display information** → **Upload a logo**，上传你的头像即可。

## 使用

- **自动审查**：`dev → main` 的 PR 会自动以 `ShirahaRin0[bot]` 身份发 review。
- **对话**：在 bot 的行级 review 评论下回复并带上 `@ShirahaRin0`，`shiraharin0-chat.yml` 会以 App 身份在原线程回复。
  - 只响应 `OWNER` / `MEMBER` / `COLLABORATOR` 的评论。

## 生效条件

- `opencode-review.yml` 会尝试用 App token；没配置时自动回退到 `github-actions[bot]`。
- `shiraharin0-chat.yml` 在未配置 `SHIRAHARIN0_APP_ID` 时直接跳过。
