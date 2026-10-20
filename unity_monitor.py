import os
import sys
import subprocess
import time
import psutil
import ctypes
import threading
import configparser
from datetime import datetime, timedelta
import pystray
from PIL import Image, ImageDraw
import winreg

# Windows API 常量定义
USER32 = ctypes.WinDLL('user32', use_last_error=True)
SW_SHOWNORMAL = 1

# 开机启动注册表配置（当前用户，无需管理员权限）
AUTOSTART_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "程序监控守护进程"

# 全局变量：控制监控循环
is_running = True


def _get_autostart_command():
    """获取开机启动命令（打包后指向EXE，脚本模式指向 python + 脚本）"""
    if getattr(sys, 'frozen', False):
        return f'"{sys.executable}"'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}"'


def is_autostart_enabled():
    """检查开机启动是否已启用"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, AUTOSTART_VALUE_NAME)
            return value == _get_autostart_command()
    except OSError:
        return False


def set_autostart(enable):
    """启用/禁用开机启动，返回是否操作成功"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_REG_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enable:
                winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, _get_autostart_command())
            else:
                try:
                    winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False

class UnityAppMonitor:
    def __init__(self):
        """
        程序监控守护进程（带配置文件+初次启动延迟）
        """
        # 第一步：先初始化基础路径和日志目录（解决提前调用log的问题）
        self.current_dir = os.path.dirname(os.path.abspath(sys.executable) if getattr(sys, 'frozen', False) else __file__)
        self.log_base_dir = os.path.join(self.current_dir, "ProcessDaemon_Log")
        os.makedirs(self.log_base_dir, exist_ok=True)
        self.config_path = os.path.join(self.current_dir, "monitor_config.ini")
        
        # 第二步：读取配置文件（此时log已初始化，可正常输出）
        self.config = self._load_config()
        
        # 监听开关（托盘菜单可随时开启/关闭）
        self.monitoring_enabled = threading.Event()
        self.monitoring_enabled.set()
        
        # 第三步：加载配置参数
        self.app_path = self._get_config_path('APP_PATH')  # 从配置文件获取目标程序路径
        self.app_name = os.path.basename(self.app_path).lower() if self.app_path else ""
        
        # 延迟配置
        self.restart_delay = int(self.config.get('DELAY', 'RESTART_DELAY', fallback=8))          # 崩溃重启延迟
        self.first_start_delay = int(self.config.get('DELAY', 'FIRST_START_DELAY', fallback=0)) # 初次启动延迟
        self.window_check_timeout = int(self.config.get('DELAY', 'WINDOW_CHECK_TIMEOUT', fallback=15)) # 窗口检测超时
        
        # 运行状态记录
        self.last_crash_time = None
        self.last_restart_time = None
        self.program_start_time = None
        self.status_report_interval = 60
        self.last_report_time = time.time()

    def _load_config(self):
        """加载/初始化配置文件"""
        config_path = self.config_path
        config = configparser.ConfigParser()
        
        # 如果配置文件不存在，创建默认配置
        if not os.path.exists(config_path):
            self._log(f"未找到配置文件，创建默认配置: {config_path}")
            config['APP'] = {
                'APP_PATH': '互动软件.exe',  # 默认同目录下的程序名
                'COMMENT': '目标程序路径，支持绝对路径或相对路径（相对于脚本/EXE目录）'
            }
            config['DELAY'] = {
                'FIRST_START_DELAY': '0',          # 初次启动延迟（秒）
                'RESTART_DELAY': '8',              # 崩溃后重启延迟（秒）
                'WINDOW_CHECK_TIMEOUT': '15',      # 窗口检测超时（秒）
                'COMMENT': '所有延迟单位：秒'
            }
            # 保存默认配置
            with open(config_path, 'w', encoding='utf-8') as f:
                config.write(f)
        else:
            # 读取现有配置
            config.read(config_path, encoding='utf-8')
            self._log(f"成功加载配置文件: {config_path}")
        
        return config

    def _get_config_path(self, config_key):
        """解析配置文件中的路径（支持相对/绝对路径）"""
        raw_path = self.config.get('APP', config_key, fallback='井冈山互动软件.exe')
        if os.path.isabs(raw_path):
            # 绝对路径直接使用
            return raw_path
        else:
            # 相对路径 → 拼接脚本/EXE所在目录
            return os.path.join(self.current_dir, raw_path)

    def _get_today_log_file(self):
        """获取当日日志文件路径"""
        today = datetime.now().strftime("%Y-%m-%d")
        return os.path.join(self.log_base_dir, f"daemon_log_{today}.log")

    def _log(self, message):
        """日志输出：控制台+按日期存储到指定目录"""
        if "module 'ctypes' has no attribute" not in message:
            log_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            log_msg = f"[{log_time}] {message}"
            
            # 仅在有控制台时输出（打包-w后无控制台）
            if not getattr(sys, 'frozen', False) or '-w' not in sys.argv:
                print(log_msg)
            
            # 写入日志文件
            log_file = self._get_today_log_file()
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(log_msg + "\n")

    def _calculate_running_time(self):
        """计算当前程序运行时长"""
        if self.program_start_time:
            running_seconds = int((datetime.now() - self.program_start_time).total_seconds())
            hours = running_seconds // 3600
            minutes = (running_seconds % 3600) // 60
            seconds = running_seconds % 60
            return f"{hours}小时{minutes}分钟{seconds}秒"
        return "未运行"

    def _report_status(self):
        """生成并输出状态报告"""
        running_procs = self._get_running_processes()
        proc_count = len(running_procs)
        is_running = proc_count > 0
        
        running_time = self._calculate_running_time()
        crash_since = "无崩溃记录"
        if self.last_crash_time:
            crash_seconds = int((datetime.now() - self.last_crash_time).total_seconds())
            crash_hours = crash_seconds // 3600
            crash_minutes = (crash_seconds % 3600) // 60
            crash_since = f"{crash_hours}小时{crash_minutes}分钟"
        
        report = [
            "=== 程序监控状态报告 ===",
            f"当前时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"监控目标: {self.app_path}",
            f"程序运行状态: {'正常运行' if is_running else '已停止'}",
            f"当前进程数: {proc_count}",
            f"当前程序运行时长: {running_time}",
            f"最后一次崩溃距今: {crash_since}",
            f"最后一次重启时间: {self.last_restart_time.strftime('%Y-%m-%d %H:%M:%S') if self.last_restart_time else '无重启记录'}",
            "========================\n"
        ]
        
        for line in report:
            self._log(line)

    def _get_process_window_count(self, pid):
        """检测进程窗口（静默处理错误）"""
        try:
            hwnds = []
            
            def enum_windows_callback(handle, extra):
                try:
                    if USER32.IsWindowVisible(handle):
                        pid_buf = ctypes.c_ulong(0)
                        USER32.GetWindowThreadProcessId(handle, ctypes.byref(pid_buf))
                        if pid_buf.value == pid:
                            extra.append(handle)
                    return True
                except Exception:
                    return True
            
            EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.HWND, ctypes.py_object)
            callback = EnumWindowsProc(enum_windows_callback)
            USER32.EnumWindows(callback, hwnds)
            
            return len(hwnds)
        except Exception:
            return 1

    def _get_running_processes(self):
        """获取所有匹配的进程"""
        matched_pids = []
        if not self.app_name:
            return matched_pids
            
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'status']):
            try:
                proc_name = (proc.info['name'] or "").lower()
                proc_exe = (proc.info['exe'] or "").lower()

                if (self.app_name in proc_name) or (self.app_path.lower() == proc_exe):
                    window_count = self._get_process_window_count(proc.pid)
                    matched_pids.append({
                        'pid': proc.pid,
                        'name': proc.info['name'],
                        'exe': proc.info['exe'],
                        'status': proc.info['status'],
                        'window_count': window_count
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return matched_pids

    def _kill_all_matched_processes(self):
        """强制杀死所有匹配进程"""
        processes = self._get_running_processes()
        if not processes:
            return
        
        self._log(f"发现{len(processes)}个相关进程，强制关闭...")
        for proc in processes:
            try:
                p = psutil.Process(proc['pid'])
                for child in p.children(recursive=True):
                    try:
                        child.kill()
                    except Exception:
                        pass
                p.kill()
                time.sleep(2)
                if not p.is_running():
                    self._log(f"已杀死进程 PID:{proc['pid']}")
            except Exception as e:
                self._log(f"杀死进程失败 PID:{proc['pid']}: {str(e)}")

    def _start_app(self, is_first_start=False):
        """启动程序（支持初次启动延迟）"""
        # 1. 初次启动延迟处理
        if is_first_start and self.first_start_delay > 0:
            self._log(f"初次启动延迟 {self.first_start_delay} 秒...")
            time.sleep(self.first_start_delay)

        # 2. 清理残留进程
        self._kill_all_matched_processes()
        time.sleep(2)

        # 3. 检查目标程序是否存在
        if not os.path.exists(self.app_path):
            self._log(f"❌ 未找到目标程序：{self.app_path}")
            self._log(f"请检查配置文件中APP_PATH是否正确！")
            return False

        # 4. 启动程序
        try:
            self._log(f"开始启动程序: {self.app_path}")
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags = subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = SW_SHOWNORMAL
            
            self.process = subprocess.Popen(
                self.app_path,
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
                shell=True,
                cwd=os.path.dirname(self.app_path)
            )

            # 5. 等待窗口加载
            window_ok = False
            for i in range(self.window_check_timeout):
                running_procs = self._get_running_processes()
                if running_procs and any(p['window_count'] > 0 for p in running_procs):
                    window_ok = True
                    break
                time.sleep(1)

            if window_ok:
                self.last_restart_time = datetime.now()
                self.program_start_time = datetime.now()
                self._log(f"✅ 程序启动成功！")
                return True
            else:
                running_procs = self._get_running_processes()
                if running_procs:
                    self.last_restart_time = datetime.now()
                    self.program_start_time = datetime.now()
                    self._log(f"✅ 程序进程已运行")
                    return True
                else:
                    self._log(f"❌ 程序启动失败")
                    return False

        except Exception as e:
            self._log(f"❌ 启动程序失败: {str(e)}")
            return False

    def monitor_loop(self):
        """主监控循环"""
        global is_running
        self._log("=== 互动软件监控守护进程启动 ===")
        self._log(f"当前运行目录: {self.current_dir}")
        self._log(f"监控目标: {self.app_path}")
        self._log(f"初次启动延迟: {self.first_start_delay}秒")
        self._log(f"崩溃重启延迟: {self.restart_delay}秒")
        self._log(f"窗口检测超时: {self.window_check_timeout}秒")
        self._log(f"日志存储目录: {self.log_base_dir}\n")
        
        # 初始启动程序（带初次延迟）
        if os.path.exists(self.app_path):
            self._start_app(is_first_start=True)
        else:
            self._log(f"⚠️  启动时未找到目标程序：{self.app_path}")
            self._log(f"请检查配置文件中APP_PATH是否正确！\n")

        # 监控循环
        while is_running:
            try:
                # 监听关闭时暂停检测（程序本身不受影响）
                if not self.monitoring_enabled.is_set():
                    time.sleep(1)
                    continue

                # 每分钟状态报告
                current_time = time.time()
                if current_time - self.last_report_time >= self.status_report_interval:
                    self._report_status()
                    self.last_report_time = current_time

                # 检查程序状态
                running_procs = self._get_running_processes()
                proc_count = len(running_procs)

                if proc_count == 0 and is_running:
                    self.last_crash_time = datetime.now()
                    self._log("⚠️  检测到程序已退出/崩溃！")
                    time.sleep(self.restart_delay)
                    self._start_app(is_first_start=False)  # 崩溃重启不触发初次延迟
                    self.last_report_time = current_time
                elif proc_count > 0 and all(p['window_count'] == 0 for p in running_procs):
                    self._log("⚠️  进程存在但未检测到窗口，暂不重启")

                time.sleep(1)

            except Exception as e:
                self._log(f"❌ 监控出错: {str(e)}")
                time.sleep(5)
        
        # 退出时输出最后状态
        self._log("\n🛑 监控守护进程已停止")
        self._report_status()

# 系统托盘相关函数
def create_tray_icon(monitor):
    """创建系统托盘图标（右键菜单：配置文件、监听开关、开机启动、退出）"""
    # 创建简单的图标（绿色圆形，无需外部文件）
    def create_image(width, height, color1, color2):
        image = Image.new('RGB', (width, height), color1)
        draw = ImageDraw.Draw(image)
        draw.ellipse((1, 1, width-2, height-2), fill=color2)
        return image

    # 打开配置文件
    def on_open_config(icon, item):
        try:
            if not os.path.exists(monitor.config_path):
                monitor._load_config()  # 配置文件缺失时重新生成默认配置
            os.startfile(monitor.config_path)
            monitor._log(f"打开配置文件: {monitor.config_path}")
        except Exception as e:
            monitor._log(f"打开配置文件失败: {str(e)}")

    # 切换监听状态
    def on_toggle_monitor(icon, item):
        if monitor.monitoring_enabled.is_set():
            monitor.monitoring_enabled.clear()
            monitor._log("监听已关闭，暂停崩溃守护")
        else:
            monitor.monitoring_enabled.set()
            monitor.last_report_time = time.time()
            monitor._log("监听已开启，恢复崩溃守护")

    # 切换开机启动
    def on_toggle_autostart(icon, item):
        if is_autostart_enabled():
            ok = set_autostart(False)
            monitor._log("已关闭开机启动" if ok else "关闭开机启动失败")
        else:
            ok = set_autostart(True)
            monitor._log("已开启开机启动" if ok else "开启开机启动失败")

    # 退出函数
    def on_exit(icon, item):
        global is_running
        is_running = False
        monitor._log("用户通过托盘菜单退出")
        icon.stop()

    # 创建图标
    image = create_image(64, 64, 'white', 'green')

    # 创建菜单（监听/开机启动为勾选项）
    menu = pystray.Menu(
        pystray.MenuItem('打开配置文件', on_open_config),
        pystray.MenuItem('监听', on_toggle_monitor,
                         checked=lambda item: monitor.monitoring_enabled.is_set()),
        pystray.MenuItem('开机启动', on_toggle_autostart,
                         checked=lambda item: is_autostart_enabled()),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('退出', on_exit)
    )

    # 创建系统托盘图标
    icon = pystray.Icon("程序监控守护进程", image, "程序监控守护进程", menu)

    # 启动托盘图标（后台运行）
    icon.run()

def main():
    """主函数：启动监控和系统托盘"""
    # 安装依赖（仅脚本运行时）
    try:
        import psutil
        import pystray
        from PIL import Image
        import configparser
    except ImportError as e:
        print(f"缺少依赖库: {e.name}，正在自动安装...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", e.name])
        import psutil
        import pystray
        from PIL import Image
        import configparser

    # 创建监控实例（自动读取配置）
    monitor = UnityAppMonitor()
    
    # 启动监控线程
    monitor_thread = threading.Thread(target=monitor.monitor_loop)
    monitor_thread.daemon = True
    monitor_thread.start()
    
    # 启动系统托盘（主线程）
    create_tray_icon(monitor)

if __name__ == "__main__":
    # 启动主程序
    main()
