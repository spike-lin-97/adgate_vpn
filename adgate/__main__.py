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
        print()
        print("首次启动已创建后台管理员。口令只显示这一次，并写入：")
        print(f"  {data / 'initial_admin_password.txt'}")
        print(f"  用户名: admin" if not os.environ.get("ADGATE_ADMIN_USER") else f"  用户名: {os.environ.get('ADGATE_ADMIN_USER')}")
        print(f"  密码:   {password}")
        print("登录后台后请自行保管，确认记下后可以删除该文件。")
        print()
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
