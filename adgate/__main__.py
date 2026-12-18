from __future__ import annotations

import logging
import os

import uvicorn

from adgate.app import create_app, default_data_dir


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("ADGATE_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    data = default_data_dir()
    app = create_app(data)
    web = app.state.store.section("web")
    password = app.state.initial_admin_password
    if password and app.state.admin_password_generated:
        print(f"首次启动的管理员凭据已写入 {data / 'initial_admin_password.txt'}，请安全保存后删除该文件。", flush=True)
    elif password:
        print("已按 ADGATE_ADMIN_PASSWORD 创建后台管理员。")
    uvicorn.run(
        app,
        host=str(web["host"]),
        port=int(web["port"]),
        log_level=os.environ.get("ADGATE_LOG_LEVEL", "info").lower(),
    )


if __name__ == "__main__":
    main()
