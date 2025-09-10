### zhuzhu 吹水
这玩意是我自己源码编译的gum,里面去除了frda-java-bridge,所以直接可以在外部构建完整的java-brige,我自己修改的gum暂时无计划开源


### How to compile & load

```sh
$ git clone https://github.com/oleavr/frida-agent-example.git
$ cd frida-agent-example/
$ npm install
$ frida -U -f com.example.android -l _agent.js
```

### Development workflow

To continuously recompile on change, keep this running in a terminal:

```sh
$ npm run watch
```

And use an editor like Visual Studio Code for code completion and instant
type-checking feedback.
