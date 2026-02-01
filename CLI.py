import hashlib
import secrets
import wx
import socket
import threading
from wx import EVT_BUTTON
from TCP_AES import send_with_AES,recv_with_AES
from tcp_by_size import send_with_size, recv_by_size
import os
from AES_Decryption import get_user_and_request_code,Decrypt_AES,Encrypt_AES
import sympy
from RSA import RSA_CLASS
import base64

iv = os.urandom(16)
all_to_die = False
APP_SIZE_X = 500
APP_SIZE_Y = 400
DEBUG = True
BIT_SIZE_PRIME = 512

class WxChatClient(wx.Dialog):
    def __init__(self, parent, id, title, ip):
        super().__init__(parent, id, title, size=(APP_SIZE_X, APP_SIZE_Y))
        self.ip = ip
        self.state = "start"
        self.sock = socket.socket()
        self.connected = False
        self.Threads = []
        self.LButtoms = []
        self.CButtoms = []
        self.SButtoms = []
        self.IsLogin = False
        self.messages_to_send = {}
        self.users_DHellman = {}
        self.username = ''
        self.Key_option = 'DP'
        self.RSA_instance = RSA_CLASS()

# region Buttons

# LButtoms:
        self.IPServ = wx.TextCtrl(self, pos=(150, 50), size=(200, 25))
        self.IPServ.SetHint('Server IP')

        self.Key_option = wx.Choice(self, pos=(360, 50), size=(50, 50), choices=['DP', 'RSA'])
        self.LButtoms.append(self.Key_option)

        self.Connectbtm = wx.Button(self, label='Connect', pos=(175, 85), size=(150, 30))
        self.Connectbtm.SetBackgroundColour((0, 150, 0))
        self.Connectbtm.SetForegroundColour((255, 255, 255))

        self.userE = wx.TextCtrl(self, pos=(150, 140), size=(200, 25))
        self.userE.SetHint('Username')
        self.userE.Enable(False)
        self.LButtoms.append(self.userE)

        self.PassE = wx.TextCtrl(self, pos=(150, 180), size=(170, 25), style=wx.TE_PASSWORD)
        self.PassE.SetHint('Password')
        self.PassE.Enable(False)
        self.LButtoms.append(self.PassE)

        self.toggle_button = wx.Button(self, label="Show", pos=(325, 180), size=(50, 25))
        self.LButtoms.append(self.toggle_button)

        self.Login_err = wx.StaticText(self, label='Username or password not correct', pos=(160, 120))
        self.Login_err.SetForegroundColour((255, 0, 0))
        self.LButtoms.append(self.Login_err)

        self.btmLog = wx.Button(self, label='Login', pos=(175, 230), size=(150, 30))
        self.btmLog.SetBackgroundColour((0, 0, 150))
        self.btmLog.SetForegroundColour((255, 255, 255))
        self.LButtoms.append(self.btmLog)

#Sign In
        self.toggle_login_signup_button = wx.Button(self, label="Sign In", pos=(350, 140), size=(50, 25))
        self.LButtoms.append(self.toggle_login_signup_button)

#Exit
        self.exitBtn = wx.Button(self, label="Exit", pos=(175, 280), size=(150, 30))
        self.exitBtn.SetBackgroundColour((150, 0, 0))
        self.exitBtn.SetForegroundColour((255, 255, 255))

#CButtoms:
        self.user_online = wx.ListBox(self, pos=(500,260),  size=(150,50) ,style = wx.LB_SINGLE)
        self.user_online.SetBackgroundColour((50,150,250,255))
        self.user_online.SetForegroundColour((255,0,0))
        self.CButtoms.append(self.user_online)

        self.DataFromServer = wx.StaticText(self, label='Data from server', pos=(55,30))
        self.DataFromServer.SetForegroundColour((0, 0, 255))
        self.CButtoms.append(self.DataFromServer)

        self.msg = wx.ListBox(self, pos=(20,50),  size=(150,200) ,style = wx.LB_SINGLE)
        self.msg.SetBackgroundColour((50,150,250,255))
        self.CButtoms.append(self.msg)

        self.ToSend = wx.TextCtrl(self, pos=(180, 225), size=(200, 25))
        self.ToSend.SetHint('To Send')
        self.CButtoms.append(self.ToSend)

        self.ToSend_btm = wx.Button(self, label="Send", pos=(390, 225), size=(75, 25))
        self.ToSend_btm.SetBackgroundColour((0, 150, 255))
        self.ToSend_btm.SetForegroundColour((255, 255, 255))
        self.CButtoms.append(self.ToSend_btm)

        self.UserToSend = wx.TextCtrl(self, pos=(180, 185), size=(200, 25))
        self.UserToSend.SetHint('User To Send')
        self.CButtoms.append(self.UserToSend)

        self.ErrorText = wx.StaticText(self, label='Errors Comments', pos=(535,30))
        self.ErrorText.SetForegroundColour((255, 0, 0))
        self.CButtoms.append(self.ErrorText)

        self.Errors = wx.ListBox(self, pos=(500,50),  size=(150,200) ,style = wx.LB_SINGLE)
        self.Errors.SetBackgroundColour((50,150,250,255))
        self.Errors.SetForegroundColour((255,0,0))
        self.CButtoms.append(self.Errors)

# Bind:
        self.btmLog.Bind(wx.EVT_BUTTON, self.Login_Check)
        self.toggle_button.Bind(wx.EVT_BUTTON, self.toggle_password)
        self.Connectbtm.Bind(wx.EVT_BUTTON, self.connectsrv)
        self.exitBtn.Bind(wx.EVT_BUTTON, self.on_exit)
        self.ToSend_btm.Bind(wx.EVT_BUTTON,self.Send_Data)
        self.toggle_login_signup_button.Bind(wx.EVT_BUTTON, self.toggle_login_signup)
        self.Bind(wx.EVT_CLOSE, self.on_exit)

#endregion

# Main:
        self.ShowLogin()
        self.Recive()
        self.ShowModal()



#region HandleRequest
    def handle_request(self, data):
        if DEBUG:
            print(f'\n**********\nData Recived: {data[:10]}\n**********\n')
        if not self.IsLogin:
            self.handle_pre_login(data)
        else:
            self.handle_post_login(data)

    def handle_pre_login(self, data):

        if data[:3] == b'DPE':
            bd = data.split(b'~')
            user_from = bd[1]
            iv = bd[2]
            encrypted_data = b'~'.join(bd[3:])
            data = Decrypt_AES(self.users_DHellman[user_from.decode()]['Shared_Key'],iv,encrypted_data)
            print(f'\n**********\nTHE MESSAGE IS: {data}\n**********\n')
            return self.handle_pre_login(data)
        else:
            data = data.decode()
            if data.startswith('SRA'):
                self.RSA_change(data)
            elif data == 'SLG~Login Successful':
                self.Login_successful()
                self.IsLogin = True

            elif data.startswith('ACK'):
                print("AES key established successfully. You can now securely communicate.")
                self.aes_established = True

            elif data == 'SLG~Login Unsuccessful':
                self.Login_err.Show()

            elif data == 'SIG~Completed!':
                self.Login_Check('a')

            elif data == 'ERR~Username not Good':
                wx.MessageBox("Error: UserName Not Good", "Sign In Error", wx.ICON_ERROR)
                self.IPServ.Enable(True)

            elif data.startswith('PBP'):
                self.PBP(data)

            elif data.startswith('DHD'):
                if DEBUG:
                    data = data.split('~')
                    user = data[1]
                    print(f"\n**********\n[INFO] DH Key Exchange Completed Shared Key: {self.users_DHellman[user]['Shared_Key']}\n**********\n")

    def handle_post_login(self, data):
        if data[:3] == b'DPE':
            bd = data.split(b'~')
            user_from = bd[1]
            iv = bd[2]
            encrypted_data = b'~'.join(bd[3:])
            data = Decrypt_AES(self.users_DHellman[user_from.decode()]['Shared_Key'],iv,encrypted_data)
            if DEBUG:    
                print(f'\n**********\nTHE MESSAGE IS: {data}\n**********\n')
            return self.handle_post_login(data)
        else:
            request_parts = data.split(b'~') 
            data = data.decode()

            print(f'\n**********\nGET: {data}')
            
            if data.startswith('ACK'):
                for i in self.messages_to_send:
                    send = self.Handle_send(request_parts[1],i)
                    send_with_size(self.sock,send)

            if data.startswith('SRA') or 'SRA' in data:
                self.RSA_change(data)
            if data.startswith('RSA'):
                reply = self.start_RSA(request_parts)
            elif data.startswith('SER'):
                reply = self.Get_RSA_Key(request_parts)
            elif data.startswith('DHR'):
                self.handle_dh_request(data)

            elif data.startswith('DIS'):
                data = data.split('~')
                user = data[1][data[1].find(':') + 2:data[1].find('has')]
                user = user.strip()
                lst = []
                for i in self.user_online.GetItems():
                    if i.strip() != user:
                        print(f'\n\n\nuser: {user} i: {i}')
                        lst.append(i)   
                if DEBUG:
                    print(f'[INFO] User disconnected: ~{user}')
                
                if DEBUG:
                    print(f'[INFO] User {user} removed from list.\n**********\n')
                
                self.user_online.Clear()

                for i in lst:
                    self.user_online.Append(i)
                self.user_online.Refresh()
                
                if user in self.users_DHellman:
                    self.users_DHellman.pop(user)
                self.msg.Append(data[1])
                self.msg.Refresh()

            elif data.startswith('USS'):
                data = data.split('~')
                self.user_online.Clear()
                for user in data[1:]:
                    if user.strip() != self.username:
                        if user.strip() not in self.user_online.GetItems():
                            self.user_online.Append(user)
                self.user_online.Refresh()

            elif data.startswith('PBP'):
                self.PBP(data)

            elif data.startswith('DHK'):
                self.handle_dh_key(data)

            elif data.startswith('DHD'):
                data = data.split('~')
                user = data[2]
                
                for i in self.messages_to_send[user]:
                    send = self.Handle_send(user,i)
                    send_with_size(self.sock,send)
                if DEBUG:
                    print(f'\n**********\n[INFO] Message sent to {user}: {send}')
                    print(f"[INFO] DH Key Exchange Completed. Shared Key: {self.users_DHellman[user]['Shared_Key']}\n**********\n")

            elif data.startswith('ERR'):
                self.Errors.Append(data)
                self.Errors.Refresh()

            elif data.startswith('SAS'):
                pass

            else:
                if data.startswith('STS'):
                    user = data.split('~')[3]
                    message = data.split('~')[1]
                    data = f'{user} sent: {message}'
                if data.startswith('user:') and 'has connected' in data:
                    user_start = data.find(':') + 1
                    user_end = data.find('has connected')
                    self.user_online.Append(data[user_start:user_end].strip())
                if '~' not in data:
                    self.msg.Append(data)
                    self.msg.Refresh()

#endregion HandleRequest

#region DHelman

    def RSA_change(self, data):
        _ , user_from, user_to, server_public_key_pem = data.split('~')
        self.users_DHellman[user_from] = {}

        if server_public_key_pem.startswith("b'") and server_public_key_pem.endswith("'"):
            server_public_key_pem = server_public_key_pem[2:-1]
        server_public_key_pem = server_public_key_pem.replace("\\n", "\n")
        
        server_public_key_pem_bytes = server_public_key_pem.encode()

        self.users_DHellman[user_from]['his_Public_Key'] = server_public_key_pem_bytes
        self.users_DHellman[user_from]['Shared_Key'] = os.urandom(32)

        self.RSA_instance.set_other_public(server_public_key_pem_bytes)
        encrypted_key = self.RSA_instance.encrypt_RSA(self.users_DHellman[user_from]['Shared_Key'])
        encrypted_key_b64 = base64.b64encode(encrypted_key).decode('utf-8')

        reply = f'SER~{user_from}~{self.username}~{encrypted_key_b64}'

        if DEBUG:
            print(f"\n**********\n[DEBUG] Public Key: {str(server_public_key_pem_bytes)[:15]}")
            print(f"[INFO] AES shared key (generated locally): {str(self.users_DHellman[user_from]['Shared_Key'].hex())[:15]}")
            print(f"[DEBUG] Encrypted key (base64): {str(encrypted_key_b64)[:15]}")
            print(f'\n\n[INFO] Sending RSA key to {user_from}:\n{reply}\n**********\n')

        send_with_size(self.sock, reply.encode())

    def start_RSA(self,request_parts):
        user_with = request_parts[1].decode()

        if DEBUG:
            print(f"\n**********\n[INFO] Starting RSA key exchange with {user_with}\n**********\n")
        self.users_DHellman[user_with] = {'Type': 'RSA', 'RSA': self.RSA_instance}
        self.users_DHellman[user_with]['My_Public_key'] = self.RSA_instance.public_key
        self.users_DHellman[user_with]['My_Private_key'] = self.RSA_instance.private_key
        reply = f'SRA~{self.username}~{user_with}~{self.users_DHellman[user_with]['My_Public_key']}'
        send_with_size(self.sock, reply.encode())


    def Get_RSA_Key(self,request_parts):
        try:
            user_with = request_parts[2].decode()
            encrypted_key_b64 = request_parts[3].decode() 
            encrypted_key = base64.b64decode(encrypted_key_b64)

            aes_key = self.RSA_instance.decrypt_RSA(encrypted_key)

            self.users_DHellman[user_with]['Shared_Key'] = aes_key
            if DEBUG:
                print(f"\n**********\n[INFO] GET RSA KEY FROM {user_with}")
                print(f"[DEBUG] Public Key: {self.users_DHellman[user_with]['My_Public_key']}")
                print(f"[DEBUG] Encrypted key (base64): {str(encrypted_key_b64)[:15]}\n\n Encrypted key: {str(encrypted_key.hex())[:15]}")
                print(f"[INFO] AES key successfully established: {str(aes_key.hex())[:15]}\n**********\n")

            reply = f'ACK~{self.username}~AES key established successfully.'
            reply = self.Handle_send(user_with, reply)
            send_with_size(self.sock, reply)

        
        except Exception as e:
            print(f"\n**********\n[ERROR] Failed to establish AES key: {str(e)}\n**********\n")
            return f'ERR~{str(e)}'

    def generate_large_prime(self,bits=2048):
        return sympy.randprime(2** (bits-1),2 ** bits)

    def generate_dh_keys(self,base=2,prime=-1):
        private_key = secrets.randbelow(10000 - 2) + 2
        if prime == -1:
            prime = self.generate_large_prime()

        public_key = pow(base, private_key, prime)

        if DEBUG:
            print(f"\n**********\n[DEBUG] Generated Private Key: {private_key}")
            print(f"[DEBUG] Generated Public Key: {public_key}\n**********\n")

        return private_key,public_key,base,prime

    def PBP(self,data):
        parts = data.split('~')
        user_from = self.username
        try:
            user = parts[5]
            public = int(parts[2])
            base = int(parts[3])
            prime = int(parts[4])
            private_key,public_key,m_base,m_prime = self.generate_dh_keys(base,prime)
            shared_key_original = pow(public, private_key, prime)
            shared_key_original = hashlib.sha256((str(shared_key_original)).encode()).digest()
            if DEBUG:
                print(f'Shared key: {str(shared_key_original)[:15]}')

            self.users_DHellman[user] = {'My_Private_Key':private_key,'My_Public_Key':public_key,
                                         'User_Public_key':public,'base':base,
                                         'prime':prime,'Shared_Key':shared_key_original}

            reply = f'DHK~{user}~{public_key}~{prime}~{user_from}'.encode()
            if DEBUG:
                print(f'[INFO] SENT: {reply}\n**********\n')
            send_with_size(self.sock,reply)

        except ValueError as e:
            print(f"\n**********\n[ERROR] Invalid DH parameter received: {str(e)}\n**********\n")

    def make_DHellman(self,user):
        send_with_size(self.sock, b'DHR~' + user.encode() + b'~' + self.username.encode())
        if DEBUG:
            print(f'\n**********\nSENT DHR: {user}\n**********\n')
        # send_with_AES(self.sock, 'DHR~', self.shared_key_original, iv)

    def handle_dh_request(self, data):
        data = data.split('~')
        user_from = self.username

        user = data[2]
        private_key, public_key, base, prime = self.generate_dh_keys()
        reply = f'PBP~{user}~{public_key}~{base}~{prime}~{user_from}'
        if DEBUG:
            print(f'DH REQUEST REPLY:{reply}')
        send_with_size(self.sock, reply.encode())
        self.users_DHellman[user] = {'My_Private_Key': private_key, 'My_Public_Key': public_key,
                                     'base': base,'prime': prime,}

    def handle_dh_key(self,data):
        request_parts = data.split('~')

        user =request_parts[4]
        client_public = int(request_parts[2])
        prime = int(request_parts[3])
        private_key =   self.users_DHellman[user]['My_Private_Key']
        shared_key = self.calculate_shared_key(client_public, private_key, prime)
        shared_key = hashlib.sha256((str(shared_key)).encode()).digest()

        self.users_DHellman[user]['User_Public_key'] = client_public
        self.users_DHellman[user]['Shared_Key'] = shared_key
        reply = f'DHD~{user}~{self.username}~Shared key established.'
        if DEBUG:
            print(f'\n**********\nClient Public: {str(client_public)[:15]}\nShared Key: {str(shared_key)[:15]}')
            print(f'REPLIED: {reply}\n**********\n')
        send_with_size(self.sock, reply.encode())

    def calculate_shared_key(self,their_public, my_private, prime):
        try:
            shared_key = pow(their_public, my_private, prime)
            if DEBUG:
                print(f"\n**********\n[INFO] Calculated Shared Key: {str(shared_key)[:15]}\n**********\n")
            return shared_key
        except Exception as e:
            print(f"ERR: Failed to calculate shared key: {str(e)}")
            return None


#endregion DHelman

#region Functions

    def connectsrv(self, event):
        try:
            self.ip = self.IPServ.GetValue()
            self.IPServ.Enable(False)
            self.sock.settimeout(2)
            self.sock.connect((self.ip, 3001))

            if self.Key_option.GetString(self.Key_option.GetSelection()) == 'DP':    
                send_with_size(self.sock, b'DHR~SERVER')
                #send_with_AES(self.sock, 'DHR~', self.shared_key_original, iv)
            else:
                send_with_size(self.sock, b'RSA~SERVER~' + str(self.username).encode())
                #send_with_AES(self.sock, 'RSA~', self.shared_key_original, iv)

            self.userE.Enable(True)
            self.PassE.Enable(True)
            self.change_to_disconnect()
            self.toggle_button.Enable(True)
            self.btmLog.Enable(True)
            self.connected = True

        except Exception as err:
            wx.MessageBox("Error connecting to server.", "Connection Error", wx.ICON_ERROR)
            self.IPServ.Enable(True)

    def toggle_login_signup(self, event):
        if self.btmLog.GetLabel() == 'Login':
            self.btmLog.SetLabel('Sign In')
            self.btmLog.Bind(EVT_BUTTON,self.Sign_In)
            self.toggle_login_signup_button.SetLabel('Login')
        else:
            self.btmLog.SetLabel('Login')
            self.btmLog.Bind(wx.EVT_BUTTON, self.Login_Check)
            self.toggle_login_signup_button.SetLabel('Sign In')

    def Sign_In(self,evt):
        username = self.userE.GetValue()
        password = self.PassE.GetValue()
        send = f"SGN~{username}~{password}"
        send = self.Handle_send('SERVER',send)

        send_with_size(self.sock, send)
        #send_with_AES(self.sock, send, self.shared_key_original, iv)

    def Send_Data(self,evt):

        to_send = self.ToSend.GetValue()
        user_to_send = self.UserToSend.GetValue()

        #region Design
        self.ToSend.SetLabel('')
        self.ToSend.SetHint('To Send')
        self.UserToSend.SetLabel('')
        self.UserToSend.SetHint('User To Send')
        #endregion Design

        if to_send:
            to_send = 'STS~' +  to_send + '~' + user_to_send + '~' + self.username
            if user_to_send not in self.users_DHellman and user_to_send != self.username:
                if self.Key_option.GetString(self.Key_option.GetSelection()) == 'DP':
                    self.make_DHellman(user_to_send)
                else:
                    send_with_size(self.sock, b'RSA~'  + user_to_send.encode() + b'~' + self.username.encode())
                if user_to_send not in self.messages_to_send:
                    self.messages_to_send[user_to_send] = []
                self.messages_to_send[user_to_send].append(to_send)
                return
            #send_with_AES(self.sock, to_send, self.shared_key_original, iv)
            send = self.Handle_send(user_to_send,to_send)
            send_with_size(self.sock,send)
            if DEBUG:
                print(f'[INFO] Sent to {user_to_send}: {send}')

    def change_to_disconnect(self):
        self.Connectbtm.SetLabel('Disconnect')
        self.Connectbtm.Bind(wx.EVT_BUTTON, self.disconnectsrv)

    def disconnectsrv(self, evt):
        self.send_disconnect()
        send_with_size(self.sock, b'')
        self.sock.close()
        self.sock = socket.socket()
        self.Connectbtm.SetLabel('Connect')
        self.IPServ.Enable(True)
        self.Connectbtm.Bind(wx.EVT_BUTTON, self.connectsrv)
        self.ShowLogin()
        self.IsLogin = False
        self.connected = False

    def send_disconnect(self):
        to_send = 'DSC~' + self.username 
        to_send = self.Handle_send('SERVER',to_send)
        send_with_size(self.sock, to_send)

    def Login_Check(self, event):
        username = self.userE.GetValue()
        self.username = username
        password = self.PassE.GetValue()
        send = f"LGN~{username}~{password}"

        send = self.Handle_send('SERVER',send)
        send_with_size(self.sock, send)
        # send_with_AES(self.sock, send, self.shared_key_original, iv)

    def Handle_send(self,user_to,send):
        try:
            send = Encrypt_AES(send,self.users_DHellman[user_to]['Shared_Key'],iv)
            send = b'DPE~' + user_to.encode() + b'~' + self.username.encode() + b'~' + iv + b'~' + send
            if DEBUG:
                print(b'SENT: ' + send)
            return send
        except Exception as e:
            print(f"[ERROR] Failed to encrypt message: {str(e)}")
            return None

    def toggle_password(self, event):
        if self.PassE.GetWindowStyle() & wx.TE_PASSWORD:
            self.PassE.SetWindowStyle(wx.TE_LEFT)
            self.toggle_button.SetLabel("Hide")
        else:
            self.PassE.SetWindowStyle(wx.TE_PASSWORD)
            self.toggle_button.SetLabel("Show")
        self.PassE.Refresh()

    def on_exit(self, event):
        global all_to_die
        try:
            if self.connected:
                self.send_disconnect()
            all_to_die = True
            self.Destroy()
            if self.sock.fileno() != -1:
                self.sock.close()
        
        except Exception as err:
            print(str(err))


    def Recive(self):
        listener = threading.Thread(target=self.listen,daemon=True)
        self.Threads.append(listener)
        listener.start()

    def listen(self):
        global all_to_die
        while not all_to_die:
            try:
                if self.sock.fileno() != -1:
                    self.sock.settimeout(1)
                    data = recv_by_size(self.sock)
                    if DEBUG:
                        print(f'[INFO] Data received: {data[:10]}')
                    if not data:
                        break

                    self.handle_request(data)

            except socket.error as e:
                if e.errno == 10035 or str(e) == "timed out":
                    continue
                else:
                    #print(f'ERROR: {str(e)}')
                    pass

    def Login_successful(self):
        self.HideLogin()

    def HideLogin(self):
        for i in self.LButtoms:
            i.Hide()
        self.Connectbtm.SetPosition((250, 85))
        self.IPServ.SetPosition((225, 50))
        for i in self.CButtoms:
            i.Show()
        self.SetSize(APP_SIZE_X+200,APP_SIZE_Y)
        self.Refresh()

    def ShowLogin(self):
        for i in self.LButtoms:
            i.Show()
        self.Connectbtm.SetPosition((175, 85))
        self.IPServ.SetPosition((150, 50))
        self.userE.Enable(False)
        self.userE.SetLabel('')
        self.PassE.Enable(False)
        self.PassE.SetLabel('')

        self.userE.SetHint('Username')
        self.PassE.SetHint('Password')

        for i in self.CButtoms:
            i.Hide()
        self.Login_err.Hide()
        self.SetSize(APP_SIZE_X,APP_SIZE_Y)
        self.Refresh()



def main(ip):
    app = wx.App(0)
    WxChatClient(None, -1, 'WX Chat Client', ip)
    app.MainLoop()

if __name__ == '__main__':
    main('127.0.0.1')

