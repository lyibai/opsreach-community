// OpsReach 受控端：装在被控电脑上，只主动外连，不开放任何监听端口
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"opsreach/internal/agent"
)

func usage() {
	fmt.Print(agent.L(`OpsReach 受控端 ` + agent.Version + `
  opsreach-agent setup --server https://控制台地址 --code 注册码 [--quiet]
                              安装、注册并启动服务；已安装过则更新程序
  opsreach-agent help --server https://控制台地址
                              临时协助：不安装，显示协助码，关闭即失效
  opsreach-agent uninstall    停止服务，删除程序和配置
  opsreach-agent doctor       检查本机到控制台和中继的连接
  opsreach-agent enroll --server https://控制台地址 --code 注册码
                              只注册，不安装服务
  opsreach-agent run          前台运行
  opsreach-agent version
`))
	os.Exit(2)
}

func main() {
	log.SetOutput(agent.LogWriter{W: os.Stderr})
	if len(os.Args) < 2 {
		if exe, err := os.Executable(); err == nil {
			if s, c, ok := agent.FromName(exe); ok { // 双击控制台下载的安装包
				os.Args = append(os.Args, "setup", "--server", s, "--code", c)
			} else if s, ok := agent.HelpName(exe); ok { // 双击临时协助程序
				agent.DropConsole()
				os.Args = append(os.Args, "help", "--server", s)
			}
		}
	}
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	cfg := fs.String("config", agent.DefaultConfig(), agent.L("配置文件"))
	server := fs.String("server", "", agent.L("控制台地址"))
	code := fs.String("code", "", agent.L("一次性注册码"))
	quiet := fs.Bool("quiet", false, agent.L("不弹出提示"))
	helpMode := fs.Bool("help-mode", false, "")
	managed := fs.Bool("managed", false, "")
	fs.Parse(os.Args[2:])
	die := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, agent.L("错误:"), agent.L(err.Error()))
			os.Exit(1)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "enroll":
		die(agent.Enroll(*server, *code, *cfg))
	case "install":
		die(agent.Install(*cfg))
		fmt.Println(agent.L("服务已安装并启动"))
	case "setup":
		if !agent.Elevated() {
			die(agent.Elevate(os.Args[1:]))
			return
		}
		err := agent.Setup(ctx, *server, *code, *cfg)
		if !*quiet {
			agent.Done(err)
		}
		die(err)
	case "help":
		admin, err := agent.Help(ctx, *server)
		if admin {
			err = agent.Elevate(os.Args[1:])
		}
		die(err)
	case "ui": // 内部使用：本机界面子进程
		agent.ServeUI(*helpMode)
	case "uninstall":
		if !agent.Elevated() {
			die(agent.Elevate(os.Args[1:]))
			return
		}
		die(agent.Purge(*cfg))
		fmt.Println(agent.L("已卸载"))
	case "doctor":
		if !agent.Doctor(ctx, *cfg) {
			os.Exit(1)
		}
	case "service":
		die(agent.RunService(ctx, *cfg))
	case "run":
		c, err := agent.LoadConfig(*cfg)
		die(err)
		c.Managed = *managed
		log.Printf("OpsReach 受控端 %s %s/%s", agent.Version, runtime.GOOS, runtime.GOARCH)
		agent.Run(ctx, c)
	case "session": // 内部使用：RDP、VNC 网关会话的子进程
		die(agent.RunChild(ctx))
	case "sandbox": // 内部使用：受限终端的降权包装
		die(agent.Sandbox(os.Args[2:]))
	case "version":
		fmt.Println(agent.Version)
	default:
		usage()
	}
}
