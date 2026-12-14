import os
import sys
import subprocess
import time
import psutil
import ctypes
import hashlib
import hmac
import threading
import configparser
from datetime import datetime, timedelta
import pystray
from pystray._util import win32 as tray_win32
from PIL import Image, ImageDraw
import winreg

# Windows API 常量定义
USER32 = ctypes.WinDLL('user32', use_last_error=True)
SW_SHOWNORMAL = 1

# 开机启动注册表配置（当前用户，无需管理员权限）
AUTOSTART_REG_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "程序监控守护进程"

# 解锁密码配置（密码只保存哈希，不保存明文）
DEFAULT_PASSWORD = "qwe123"
PASSWORD_FILE_NAME = "monitor_password.ini"
PASSWORD_HASH_ALGORITHM = "pbkdf2_sha256"
PASSWORD_HASH_ITERATIONS = 200000

# 单实例限制（互斥体名称仅在当前用户会话内有效）
SINGLE_INSTANCE_MUTEX_NAME = r"Local\UnityMonitorDaemon_SingleInstance"
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 183

# 全局变量：控制监控循环
is_running = True


def _get_app_dir():
    """获取程序所在目录（打包后为EXE所在目录，脚本模式为脚本所在目录）"""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def _get_password_file_path():
    """获取解锁密码文件路径（与程序同目录）"""
    return os.path.join(_get_app_dir(), PASSWORD_FILE_NAME)


def _make_password_hash(password):
    """生成密码哈希，格式：算法$迭代次数$盐$哈希"""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'), salt, PASSWORD_HASH_ITERATIONS)
    return f"{PASSWORD_HASH_ALGORITHM}${PASSWORD_HASH_ITERATIONS}${salt.hex()}${digest.hex()}"


def _is_valid_password_hash(stored):
    """判断密码哈希格式是否有效"""
    if not stored:
        return False
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split('$')
        return (algorithm == PASSWORD_HASH_ALGORITHM
                and int(iterations) > 0
                and len(bytes.fromhex(salt_hex)) >= 8
                and len(bytes.fromhex(digest_hex)) == 32)
    except (ValueError, TypeError, AttributeError):
        return False


def _read_password_hash():
    """读取密码哈希；文件不存在或格式损坏时返回None（表示使用默认密码）"""
    path = _get_password_file_path()
    if not os.path.exists(path):
        return None

    config = configparser.ConfigParser()
    try:
        config.read(path, encoding='utf-8')
        stored = config.get('SECURITY', 'PASSWORD_HASH', fallback=None)
    except (configparser.Error, OSError):
        return None

    return stored if _is_valid_password_hash(stored) else None


def _verify_password(password, stored):
    """校验密码；stored为None时校验默认密码"""
    if stored is None:
        return password == DEFAULT_PASSWORD
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split('$')
        if algorithm != PASSWORD_HASH_ALGORITHM:
            return False
        digest = hashlib.pbkdf2_hmac(
            'sha256', password.encode('utf-8'), bytes.fromhex(salt_hex), int(iterations))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def _save_password(password):
    """保存新密码的哈希到密码文件"""
    path = _get_password_file_path()
    config = configparser.ConfigParser()
    if os.path.exists(path):
        try:
            config.read(path, encoding='utf-8')
        except (configparser.Error, OSError):
            config = configparser.ConfigParser()
    if not config.has_section('SECURITY'):
        config.add_section('SECURITY')
    config.set('SECURITY', 'PASSWORD_HASH', _make_password_hash(password))
    with open(path, 'w', encoding='utf-8') as f:
        config.write(f)


def _prompt_password(title, prompt):
    """弹窗输入密码（输入内容以*显示），取消时返回None"""
    import tkinter as tk
    from tkinter import simpledialog

    root = tk.Tk()
    root.withdraw()
    root.attributes('-topmost', True)
    try:
        return simpledialog.askstring(title, prompt, show='*', parent=root)
    finally:
        root.destroy()


def _show_message(text, error=False):
    """弹窗提示信息"""
    MB_ICONERROR = 0x10
    MB_ICONINFORMATION = 0x40
    MB_TOPMOST = 0x40000
    MB_SETFOREGROUND = 0x10000
    flags = MB_TOPMOST | MB_SETFOREGROUND | (MB_ICONERROR if error else MB_ICONINFORMATION)
    ctypes.windll.user32.MessageBoxW(None, text, "程序监控守护进程", flags)


def _log_standalone(message):
    """不启动守护进程时写入当日日志（用于命令行修改密码等操作）"""
    try:
        log_dir = os.path.join(_get_app_dir(), "ProcessDaemon_Log")
        os.makedirs(log_dir, exist_ok=True)
        log_file = os.path.join(
            log_dir, f"daemon_log_{datetime.now().strftime('%Y-%m-%d')}.log")
        log_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"[{log_time}] {message}\n")
    except OSError:
        pass


def change_password_interactive():
    """命令行修改密码：--set-password，先验证旧密码，再输入新密码"""
    old_password = _prompt_password("修改密码", "请输入当前密码：")
    if old_password is None:
        return

    if not _verify_password(old_password, _read_password_hash()):
        _log_standalone("命令行修改密码失败：当前密码错误")
        _show_message("当前密码错误，密码未修改。", error=True)
        return

    new_password = _prompt_password("修改密码", "请输入新密码：")
    if new_password is None:
        return

    if not new_password:
        _show_message("新密码不能为空，密码未修改。", error=True)
        return

    try:
        _save_password(new_password)
    except (OSError, configparser.Error) as e:
        _log_standalone(f"命令行修改密码失败：保存密码文件出错: {str(e)}")
        _show_message(f"保存密码失败：{str(e)}", error=True)
        return

    _log_standalone("已通过命令行修改解锁密码")
    _show_message("密码修改成功。")


# 保持单实例互斥体句柄引用，进程运行期间不释放；进程退出后由系统自动回收
_single_instance_mutex = None


def _acquire_single_instance_lock():
    """获取单实例互斥体；同一会话已有实例运行时返回False"""
    global _single_instance_mutex
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_bool

    handle = kernel32.CreateMutexW(None, 0, SINGLE_INSTANCE_MUTEX_NAME)
    if not handle:
        # 无法打开同名互斥体（通常是无访问权限）视为已有实例，其他系统错误则放行
        return ctypes.get_last_error() != ERROR_ACCESS_DENIED
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        kernel32.CloseHandle(handle)
        return False
    _single_instance_mutex = handle
    return True


def _get_autostart_command():
    """获取开机启动命令（打包后指向EXE，脚本模式指向 python + 脚本）"""
    if getattr(sys, 'frozen', False):
        return f'"{sys.executable}"'
    return f'"{sys.executable}" "{os.path.abspath(__file__)}"'


def _get_resource_path(filename):
    """获取资源文件路径（兼容 PyInstaller 单文件打包模式）"""
    if getattr(sys, 'frozen', False):
        base = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, filename)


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
        self.current_dir = _get_app_dir()
        self.log_base_dir = os.path.join(self.current_dir, "ProcessDaemon_Log")
        os.makedirs(self.log_base_dir, exist_ok=True)
        self.config_path = os.path.join(self.current_dir, "monitor_config.ini")
        
        # 第二步：读取配置文件（此时log已初始化，可正常输出）
        self.config = self._load_config()
        
        # 监听开关（托盘菜单可随时开启/关闭；不持久化，守护进程启动时始终开启）
        self.monitoring_enabled = threading.Event()
        self.monitoring_enabled.set()

        # 锁定状态（每次启动自动上锁，解锁状态不持久化）
        self.locked = True
        
        # 第三步：加载配置参数
        self.app_path = self._get_config_path('APP_PATH')  # 从配置文件获取目标程序路径
        self.app_name = os.path.basename(self.app_path).lower() if self.app_path else ""
        
        # 延迟配置
        self.restart_delay = int(self.config.get('DELAY', 'RESTART_DELAY', fallback=8))          # 崩溃重启延迟
        self.first_start_delay = int(self.config.get('DELAY', 'FIRST_START_DELAY', fallback=0)) # 初次启动延迟
        self.window_check_timeout = int(self.config.get('DELAY', 'WINDOW_CHECK_TIMEOUT', fallback=15)) # 窗口检测超时

        # 状态报告配置（默认开启，间隔15分钟，可在配置文件 [REPORT] 节修改）
        self.auto_report_enabled = self.config.getboolean('REPORT', 'AUTO_REPORT', fallback=True)
        self.report_interval_minutes = int(self.config.get('REPORT', 'INTERVAL_MINUTES', fallback=15))

        # 运行状态记录
        self.last_crash_time = None
        self.last_restart_time = None
        self.program_start_time = None
        self.last_report_time = time.time()

    def get_status_text(self):
        """获取当前监控状态文本（供托盘菜单显示）"""
        if not self.monitoring_enabled.is_set():
            return "监听未工作"
        if not os.path.exists(self.app_path):
            return "目标不存在"
        if self._get_running_processes():
            return "目标正常运行"
        return "目标未运行"

    def get_last_crash_text(self):
        """获取最后崩溃时间文本"""
        if self.last_crash_time:
            return self.last_crash_time.strftime('%Y-%m-%d %H:%M:%S')
        return "无崩溃记录"

    def get_boot_time_text(self):
        """获取系统启动时间文本"""
        try:
            return datetime.fromtimestamp(psutil.boot_time()).strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            return "未知"

    def verify_password(self, password):
        """校验解锁密码（每次从密码文件读取，命令行修改密码后立即生效）"""
        return _verify_password(password, _read_password_hash())

    def set_auto_report(self, enabled):
        """开启/关闭自动状态报告，并持久化到配置文件"""
        self.auto_report_enabled = enabled
        try:
            if not self.config.has_section('REPORT'):
                self.config.add_section('REPORT')
            self.config.set('REPORT', 'AUTO_REPORT', '1' if enabled else '0')
            if not self.config.has_option('REPORT', 'INTERVAL_MINUTES'):
                self.config.set('REPORT', 'INTERVAL_MINUTES', str(self.report_interval_minutes))
            with open(self.config_path, 'w', encoding='utf-8') as f:
                self.config.write(f)
        except Exception as e:
            self._log(f"保存自动报告配置失败: {str(e)}")
        self._log(f"自动状态报告已{'开启' if enabled else '关闭'}（间隔 {self.report_interval_minutes} 分钟）")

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
            config['REPORT'] = {
                'AUTO_REPORT': '1',                # 自动记录状态报告（1开启/0关闭）
                'INTERVAL_MINUTES': '15',          # 自动记录间隔（分钟）
                'COMMENT': '自动状态报告配置'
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
            # 相对路径则拼接脚本/EXE所在目录
            return os.path.join(self.current_dir, raw_path)

    def _get_today_log_file(self):
        """获取当日日志文件路径"""
        today = datetime.now().strftime("%Y-%m-%d")
        return os.path.join(self.log_base_dir, f"daemon_log_{today}.log")

    def _get_latest_log_file(self):
        """获取最新（按修改时间）的日志文件路径"""
        try:
            logs = [os.path.join(self.log_base_dir, f)
                    for f in os.listdir(self.log_base_dir)
                    if f.startswith("daemon_log_") and f.endswith(".log")]
            if not logs:
                return None
            return max(logs, key=os.path.getmtime)
        except OSError:
            return None

    def reload_config(self):
        """重新加载配置文件（无需重启守护进程）"""
        try:
            old_path = self.app_path
            self.config = self._load_config()
            self.app_path = self._get_config_path('APP_PATH')
            self.app_name = os.path.basename(self.app_path).lower() if self.app_path else ""
            self.restart_delay = int(self.config.get('DELAY', 'RESTART_DELAY', fallback=8))
            self.first_start_delay = int(self.config.get('DELAY', 'FIRST_START_DELAY', fallback=0))
            self.window_check_timeout = int(self.config.get('DELAY', 'WINDOW_CHECK_TIMEOUT', fallback=15))
            self.auto_report_enabled = self.config.getboolean('REPORT', 'AUTO_REPORT', fallback=True)
            self.report_interval_minutes = int(self.config.get('REPORT', 'INTERVAL_MINUTES', fallback=15))
            self._log("配置文件已重新加载")
            if old_path != self.app_path:
                self._log(f"监控目标已更新: {old_path} -> {self.app_path}")
            self._log(f"监控目标: {self.app_path}")
            self._log(f"首次启动延迟: {self.first_start_delay}秒, 崩溃重启延迟: {self.restart_delay}秒, 窗口检测超时: {self.window_check_timeout}秒")
            self._log(f"自动状态报告: {'开启' if self.auto_report_enabled else '关闭'}, 间隔 {self.report_interval_minutes} 分钟")
            return True
        except Exception as e:
            self._log(f"重新加载配置文件失败: {str(e)}")
            return False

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
            self._log(f"[失败] 未找到目标程序：{self.app_path}")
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
                self._log(f"[成功] 程序启动成功！")
                return True
            else:
                running_procs = self._get_running_processes()
                if running_procs:
                    self.last_restart_time = datetime.now()
                    self.program_start_time = datetime.now()
                    self._log(f"[成功] 程序进程已运行")
                    return True
                else:
                    self._log(f"[失败] 程序启动失败")
                    return False

        except Exception as e:
            self._log(f"[失败] 启动程序失败: {str(e)}")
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
        self._log(f"自动状态报告: {'开启' if self.auto_report_enabled else '关闭'}（间隔 {self.report_interval_minutes} 分钟）")
        self._log(f"日志存储目录: {self.log_base_dir}")
        self._log("已自动上锁：解锁需在托盘菜单输入密码\n")
        
        # 初始启动程序（带初次延迟）
        if os.path.exists(self.app_path):
            self._start_app(is_first_start=True)
        else:
            self._log(f"[警告] 启动时未找到目标程序：{self.app_path}")
            self._log(f"请检查配置文件中APP_PATH是否正确！\n")

        # 监控循环
        while is_running:
            try:
                # 监听关闭时暂停检测（程序本身不受影响）
                if not self.monitoring_enabled.is_set():
                    time.sleep(1)
                    continue

                # 自动状态报告（间隔可在配置文件 [REPORT] 节配置）
                current_time = time.time()
                if self.auto_report_enabled and current_time - self.last_report_time >= self.report_interval_minutes * 60:
                    self._report_status()
                    self.last_report_time = current_time

                # 检查程序状态
                running_procs = self._get_running_processes()
                proc_count = len(running_procs)

                if proc_count == 0 and is_running:
                    self.last_crash_time = datetime.now()
                    self._log("[警告] 检测到程序已退出/崩溃！")
                    time.sleep(self.restart_delay)
                    self._start_app(is_first_start=False)  # 崩溃重启不触发初次延迟
                    self.last_report_time = current_time
                elif proc_count > 0 and all(p['window_count'] == 0 for p in running_procs):
                    self._log("[警告] 进程存在但未检测到窗口，暂不重启")

                time.sleep(1)

            except Exception as e:
                self._log(f"[失败] 监控出错: {str(e)}")
                time.sleep(5)
        
        # 退出时输出最后状态
        self._log("\n[停止] 监控守护进程已停止")
        self._report_status()

# 系统托盘相关函数
class TrayIcon(pystray.Icon):
    """托盘图标：左键和右键点击都弹出菜单，并在弹出前刷新动态菜单内容"""

    def _on_notify(self, wparam, lparam):
        if lparam in (tray_win32.WM_LBUTTONUP, tray_win32.WM_RBUTTONUP):
            self.update_menu()
        if lparam == tray_win32.WM_LBUTTONUP:
            lparam = tray_win32.WM_RBUTTONUP
        return super()._on_notify(wparam, lparam)


def create_tray_icon(monitor):
    """创建系统托盘图标（左键/右键菜单：状态信息、锁定/解锁、监听开关、开机启动、退出）"""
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

    # 重新加载配置文件
    def on_reload_config(icon, item):
        monitor.reload_config()

    # 打开最新日志
    def on_open_latest_log(icon, item):
        try:
            latest = monitor._get_latest_log_file()
            if latest and os.path.exists(latest):
                os.startfile(latest)
                monitor._log(f"打开日志: {latest}")
            else:
                monitor._log("暂无日志文件")
        except Exception as e:
            monitor._log(f"打开日志失败: {str(e)}")

    # 打开日志文件夹
    def on_open_log_folder(icon, item):
        try:
            os.startfile(monitor.log_base_dir)
            monitor._log(f"打开日志文件夹: {monitor.log_base_dir}")
        except Exception as e:
            monitor._log(f"打开日志文件夹失败: {str(e)}")

    # 切换监听状态（监听开关不写入日志；每次启动监听始终开启）
    def on_toggle_monitor(icon, item):
        if monitor.monitoring_enabled.is_set():
            monitor.monitoring_enabled.clear()
        else:
            monitor.monitoring_enabled.set()
            monitor.last_report_time = time.time()

    # 上锁（锁定时托盘菜单只保留监听和解锁）
    def on_lock(icon, item):
        monitor.locked = True
        monitor._log("已上锁，托盘菜单已限制为监听与解锁")

    # 解锁（需要输入密码）
    def on_unlock(icon, item):
        password = _prompt_password("解锁", "请输入解锁密码：")
        if password is None:
            return
        if monitor.verify_password(password):
            monitor.locked = False
            monitor._log("已解锁，全部功能已恢复")
        else:
            monitor._log("解锁失败：密码错误")
            _show_message("密码错误，解锁失败。", error=True)

    # 切换开机启动
    def on_toggle_autostart(icon, item):
        if is_autostart_enabled():
            ok = set_autostart(False)
            monitor._log("已关闭开机启动" if ok else "关闭开机启动失败")
        else:
            ok = set_autostart(True)
            monitor._log("已开启开机启动" if ok else "开启开机启动失败")

    # 手动记录状态报告到日志
    def on_report_now(icon, item):
        try:
            monitor._log("=== 手动记录状态报告 ===")
            monitor._report_status()
        except Exception as e:
            monitor._log(f"记录状态报告失败: {str(e)}")

    # 切换自动状态报告
    def on_toggle_auto_report(icon, item):
        monitor.set_auto_report(not monitor.auto_report_enabled)

    # 退出函数
    def on_exit(icon, item):
        global is_running
        is_running = False
        monitor._log("用户通过托盘菜单退出")
        icon.stop()

    # 创建图标：优先使用 LOGO.png（保留透明通道），失败时回退为绿色圆形
    try:
        image = Image.open(_get_resource_path('LOGO.png')).convert('RGBA')
        image = image.resize((64, 64), Image.LANCZOS)
    except Exception:
        image = create_image(64, 64, 'white', 'green')

    # 创建菜单（顶部为状态信息展示；锁定时只保留监听和解锁，状态信息仍可查看）
    unlocked = lambda item: not monitor.locked
    menu = pystray.Menu(
        pystray.MenuItem(lambda item: f"状态: {monitor.get_status_text()}", None, enabled=False),
        pystray.MenuItem(lambda item: f"运行时长: {monitor._calculate_running_time()}", None, enabled=False),
        pystray.MenuItem(lambda item: f"最后崩溃: {monitor.get_last_crash_text()}", None, enabled=False),
        pystray.MenuItem(lambda item: f"系统启动: {monitor.get_boot_time_text()}", None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('监听', on_toggle_monitor,
                         checked=lambda item: monitor.monitoring_enabled.is_set()),
        pystray.MenuItem('解锁', on_unlock,
                         visible=lambda item: monitor.locked),
        pystray.MenuItem('上锁', on_lock, visible=unlocked),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('开机启动', on_toggle_autostart,
                         checked=lambda item: is_autostart_enabled(), visible=unlocked),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('打开配置文件', on_open_config, visible=unlocked),
        pystray.MenuItem('重新加载配置', on_reload_config, visible=unlocked),
        pystray.MenuItem('打开最新日志', on_open_latest_log, visible=unlocked),
        pystray.MenuItem('打开日志文件夹', on_open_log_folder, visible=unlocked),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('记录状态报告到日志', on_report_now, visible=unlocked),
        pystray.MenuItem('自动记录报告', on_toggle_auto_report,
                         checked=lambda item: monitor.auto_report_enabled, visible=unlocked),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('退出', on_exit, visible=unlocked)
    )

    # 创建系统托盘图标
    icon = TrayIcon("程序监控守护进程", image, "程序监控守护进程", menu)

    # 启动托盘图标（后台运行）
    icon.run()

def main():
    """主函数：启动监控和系统托盘"""
    # 命令行修改解锁密码：--set-password（该维护命令不受单实例限制）
    if '--set-password' in sys.argv[1:]:
        change_password_interactive()
        return

    # 单实例限制：已有守护进程实例时静默退出（不弹窗、不写日志）
    if not _acquire_single_instance_lock():
        return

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
