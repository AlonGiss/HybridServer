import traceback
import socket
import threading
from tcp_by_size import send_with_size, recv_by_size
from AsyncMessages import AsyncMessages
import hashlib
import pickle
import os
import secrets
from TCP_AES import send_with_AES, recv_with_AES
from AES_Decryption import get_user_and_request_code, Decrypt_AES, Encrypt_AES
import sympy
from RSA import RSA_CLASS
import base64

# Users dictionary with usernames and passwords
USERS_FILE = "users.pkl"
async_messages = AsyncMessages()
sock_by_Key = {}
iv = os.urandom(16)
DEBUG = False
users_online = []

def logtcp(direction, tid, byte_data):
    """
    Log direction, tid, and all TCP byte array data.

    Args:
        direction (str): Direction of the message ('sent' or 'received').
        tid (str): Thread ID.
        byte_data (bytes): The data being sent or received.

    Returns:
        None
    """
    pass
    # if direction == 'sent':
    #     print(f'{tid} S LOG: Sent    >>> {byte_data}')
    # else:
    #     print(f'{tid} S LOG: Received <<< {byte_data}')

def protocol_build_reply(request, sock):
    global async_messages, sock_by_Key

    if DEBUG:
        print('\nRECIVED\n~~~~~~~~~')
        print(request)
        print('~~~~~~~~~~\n\n')

    reply = ''
    try:
        if request[:3] == b'DPE':
            data = request.split(b'~')
            user = data[1]
            user_from = data[2]
            iv = data[3]
            encrypted_data = b'~'.join(data[4:])
            if user != b'SERVER':
                if DEBUG:
                    print(f'\n**********\n[INFO] SENDING: {request}\n**********\n')
                request = data[0] + b'~' + user_from + b'~' + iv + b'~' + encrypted_data
                send_with_size(async_messages.sock_by_user[user.decode()],request)
            else:
                request = Decrypt_AES(sock_by_Key[sock]['Shared_Key'],iv,encrypted_data)
                if DEBUG:
                    print(f'\n**********\nTHE MESSAGE IS: {request}\n**********\n')
                return protocol_build_reply(request,sock)
        else:
            request_code, request_parts = decode_request(request)
            if DEBUG:    
                print(f'\n**********\nRequestCode: {request_code}, ReQuestParts: {request_parts}\n**********\n')
            if request_code == 'RSA':
                if request_parts[1] != 'SERVER':
                    if request_parts[1] in users_online:
                        async_messages.put_msg_by_user(request.decode(),request_parts[2])
                    else:
                        reply = 'ERR~UserName Not Connected'
                else:
                    reply = start_RSA(sock,request_parts[2])
            elif request_code == 'SER':
                if request_parts[1] != b'SERVER':
                    if request_parts[1] in users_online or request_parts[1].decode() in users_online:
                        async_messages.put_msg_by_user(request.decode(),request_parts[1].decode())
                    else:
                        reply = 'ERR~UserName Not Connected'
                else:
                    reply = Get_RSA_Key(sock,request_parts)
            elif request_code == 'SRA':
                if request_parts[1] != 'SERVER':
                    if request_parts[1] in users_online:
                        async_messages.put_msg_by_user(request.decode(),request_parts[2])

            elif request_code == 'DSC':
                reply = handle_disconnect(request_parts, sock)
            elif request_code == 'LGN':
                reply = handle_login(request_parts, sock, async_messages)
            elif request_code == 'SGN':
                reply = handle_register(request_parts)
            elif request_code == 'SMA':
                reply = handle_send_all(request_parts, sock, async_messages)
            elif request_code == 'STS':
                reply = handle_send_to_user(request_parts, sock, async_messages)
            elif request_code == 'DHR':
                if request_parts[1] != 'SERVER':
                    if request_parts[1] in users_online or request_parts[1].decode() in users_online:
                        async_messages.put_msg_by_user(request.decode(),request_parts[1])
                    else:
                        reply = 'ERR~UserName Not Connected'
                else:
                    reply = handle_dh_request(sock, sock_by_Key)
            elif request_code == 'PBP' or request_code == 'DHD':
                async_messages.put_msg_by_user(request.decode(), request_parts[1])
            elif request_code == 'DHK':
                if request_parts[1] != 'SERVER':
                    async_messages.put_msg_by_user(request.decode(),request_parts[1])
                else:
                    reply = handle_dh_key(request_parts, sock, sock_by_Key)
            else:
                reply = 'ERR~Unknown request code'
            if DEBUG:    
                print(f'\n**********\nReply:{reply}\n**********\n')
        return reply, False

    except Exception as err:
        if DEBUG:
            print(f'\n**********\nERRORRRRR: {err}\n**********\n')
        return f'ERR~{err}', False


def start_RSA(sock,to):
    rsa = RSA_CLASS()
    sock_by_Key[sock] = {'Type': 'RSA', 'RSA': rsa}
    sock_by_Key[sock]['My_Public_key'] = rsa.public_key
    sock_by_Key[sock]['My_Private_key'] = rsa.private_key
    return f'SRA~SERVER~{to}~{sock_by_Key[sock]['My_Public_key']}'

def Get_RSA_Key(sock,request_parts):
    try:
        encrypted_key_b64 = request_parts[3].decode() 
        encrypted_key = base64.b64decode(encrypted_key_b64)  

        rsa_instance = sock_by_Key[sock]['RSA']
        aes_key = rsa_instance.decrypt_RSA(encrypted_key)

        # Store the AES key
        sock_by_Key[sock]['Shared_Key'] = aes_key
        if DEBUG:
            print(f"\n**********\n[SERVER] AES key successfully established: {aes_key.hex()}\n**********\n")

        return 'ACK~AES key established successfully.'
    
    except Exception as e:
        return f'ERR~{str(e)}'


def decode_request(request):
    request_code = request[:3].decode()
    if request_code == 'SER':
        return request_code, request.split(b'~')
    request_parts = request.decode().split('~')
    return request_code, request_parts


def handle_login(request_parts, sock, async_messages):
    login_status = login(request_parts[1], request_parts[2])
    reply = f'SLG~{login_status}'

    if login_status == 'Login Successful':
        async_messages.sock_by_user[request_parts[1]] = sock
        async_messages.put_msg_to_all(f'user: {request_parts[1]} has connected')
        async_messages.get_async_messages_to_send(sock)
        async_messages.put_msg_by_user(f'USS~{'~'.join(users_online)}', request_parts[1])

    return reply

def handle_disconnect(request_parts, sock):
    global async_messages
    user = request_parts[1]
    async_messages.put_msg_to_all(f'DIS~user: {user} has disconnected')
    if user in async_messages.sock_by_user:
        del async_messages.sock_by_user[user]
    if user in users_online:
        users_online.remove(user)
    if sock in sock_by_Key:
        del sock_by_Key[sock]
    sock.close()
    return None



def handle_register(request_parts):
    global users_online
    if register(request_parts[1], request_parts[2]):
        users_online.append(request_parts[1])
        return 'SIG~Completed!'
    else:
        return 'ERR~Username not Good'


def Handle_send(sock,send):
    if 'Shared_Key' in sock_by_Key[sock]:
        send = Encrypt_AES(send,sock_by_Key[sock]['Shared_Key'],iv)
        send = b'DPE~SERVER~' + iv + b'~' + send
        if DEBUG:
            print(b'SENT: ' + send)
    return send


def handle_send_all(request_parts, sock, async_messages):
    sender = next((user for user, s in async_messages.sock_by_user.items() if s == sock), None)
    print(f'\n**********\nSMA request from {sender}: {request_parts[1]}\n**********\n')
    async_messages.put_msg_to_all(f'{sender} sent: {request_parts[1]}')
    return 'SSS~message to everyone'


def handle_send_to_user(request_parts, sock, async_messages):
    sender = next((user for user, s in async_messages.sock_by_user.items() if s == sock), None)
    recipient = request_parts[2]
    if DEBUG:
        print(f'\n**********\nSTS request from {sender} to {recipient}: {request_parts[1]}\n**********\n')

    if recipient in async_messages.sock_by_user:
        async_messages.put_msg_by_user(f'{sender} sent: {request_parts[1]}', recipient)
        return f'SSS~message to {recipient}'
    else:
        return f'ERR~There is no username like: {recipient}'


def handle_dh_request(sock, sock_by_Key):
    private_key, public_key, base, prime = generate_dh_keys()
    sock_by_Key[sock] = {'Type':'DP', 'Private_key':private_key, 'Public_key':public_key, 'base':base, 'prime':prime}
    reply = f'PBP~SERVER~{public_key}~{base}~{prime}~SERVER'
    if DEBUG:
        print(f'\n**********\nDH REQUEST REPLY:{reply}\n**********\n')
    return reply


def handle_dh_key(request_parts, sock, sock_by_Key):
    client_public = int(request_parts[2])
    prime = int(request_parts[3])
    private_key = sock_by_Key[sock]['Private_key']
    shared_key = calculate_shared_key(client_public, private_key, prime)
    shared_key = hashlib.sha256((str(shared_key)).encode()).digest()
    sock_by_Key[sock]['Shared_Key'] = shared_key
    if DEBUG:
        print(f'\n**********\nShared key: {shared_key}\n**********\n') 
        print(f'Client Public: {client_public}\nShared Key: {shared_key}')
    
    return 'DHD~SERVER~Shared key established.'


def calculate_shared_key(their_public, my_private, prime):
    try:
        shared_key = pow(their_public, my_private, prime)
        if DEBUG:
            print(f"[DEBUG] Calculated Shared Key: {shared_key}")
        return shared_key
    except Exception as e:
        print(f"\n**********\nERR: Failed to calculate shared key: {str(e)}\n**********\n")
        return None


def generate_large_prime(bits=2048):
    return sympy.randprime(2** (bits-1),2 ** bits)

def generate_dh_keys(base=2,prime=generate_large_prime()):
    private_key = secrets.randbelow(10000 - 2) + 2
    public_key = pow(base, private_key, prime)
    if DEBUG:
        print(f"\n**********\n[DEBUG] Generated Private Key: {private_key}")
        print(f"[DEBUG] Generated Public Key: {public_key}\n**********\n")
    return private_key, public_key, base, prime


def login(username, password):
    try:
        users = load_users()
        if username in users and users[username][1] == hash_password(password, users[username][2]):
            users_online.append(username)
            return "Login Successful"
        else:
            return "Login Unsuccessful"
    except Exception as err:
        return "ERR~" + str(err)


def handle_client(sock, tid, addr):
    global all_to_die
    global async_messages
    global users_online

    finish = False
    print(f'\n**********\nNew Client number {tid} from {addr}')
    async_messages.add_new_socket(sock)
    sock.settimeout(1)
    while not finish:
        if all_to_die:
            print('\n**********\nWill close due to main server issue\n**********\n')
            break

        try:
            byte_data = recv_by_size(sock)
            if byte_data == b'':
                print('\n**********\nSeems client disconnected\n**********\n')
                break

            logtcp('recv', tid, byte_data)

            try:
                to_send, finish = protocol_build_reply(byte_data, sock)

            except Exception as err:
                to_send = ''
                finish = False
                print(f'\n**********\nException: {err}\n**********\n')

            if to_send != '' or to_send != None:

                print(f'\n**********\n[INFO] SENDING: {to_send}\n**********\n')
                to_send = Handle_send(sock,to_send)
                send_with_size(sock, to_send)
                logtcp('sent', tid, to_send)

        except socket.timeout:
            messages = async_messages.get_async_messages_to_send(sock)
            if messages != '':
                for message in messages:
                    print(f'\n**********\n[INFO] SENDING: {to_send}\n**********\n')
                    to_send = Handle_send(sock,message)
                    send_with_size(sock, to_send)
                    logtcp('sent', tid, message)
            continue

        except Exception as err:
            break

    print(f'\n**********\nClient {tid} Exit\n**********\n')
    sock.close()




def main():
    global all_to_die
    all_to_die = False
    global async_messages
    threads = []
    srv_sock = socket.socket()
    srv_sock.bind(('0.0.0.0', 3001))
    srv_sock.listen(20)

    # next line releases the port
    i = 0
    while True:
        cli_sock, addr = srv_sock.accept()
        t = threading.Thread(target=handle_client, args=(cli_sock, str(i), addr))
        t.start()
        i += 1

        threads.append(t)

    srv_sock.close()
    print('Bye ..')


def load_users():
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, "rb") as f:
            return pickle.load(f)
    return {}


def save_users(users):
    with open(USERS_FILE, "wb") as f:
        pickle.dump(users, f)


def hash_password(password, salt):
    return hashlib.sha256((salt + password).encode()).hexdigest()


def register(username, password):
    users = load_users()

    if username in users:
        if DEBUG:
            print("\n**********\nUsername already exists.\n**********\n")
        return False

    salt = secrets.token_hex(16)
    hashed_pass = hash_password(password, salt)

    users[username] = (username, hashed_pass, salt)
    save_users(users)

    if DEBUG:
        print("\n**********\nUser registered successfully.\n**********\n")
    return True


if __name__ == '__main__':
    main()
