### 11.17 新建文件夹

  - 新建了文件夹，然后搞了一下虚拟环境。目前使用的是`venv`，Python版本是3.13，实际只需大于3.11即可。

  - 安装了`LangGraph`，目前先用着Deepseek的API。

  ```bash
  pip install langgraph
  pip install langchain-deepseek-v4
  pip install python-dotenv
  ```

  - 需要接入API key时，在项目根目录下创建一个`.env`文件，内容如下：

  ```
  DEEPSEEK_KEY=sk-*   # 填入API key
  ```
