import asyncio
import socket
import time

from my.Hw2Seti.DNSQuery import DNSQuery, DNSAnswer, DNSQuestion, DNSFlags
from my.Hw2Seti.Utils import Utils

ROOT_SERVERS = ["198.41.0.4"]


class DNSProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.transport = None
        self.cache = {}

    def connection_made(self, transport):
        self.transport = transport
        print("DNS-сервер запущен и слушает порт...")

    def datagram_received(self, data, addr):
        # data — байты полученного DNS-запроса
        # addr — кортеж (ip, port) клиента
        asyncio.create_task(self.handle_dns_query(data, addr))

    @staticmethod
    def resolve(name) -> DNSQuery:
        current_servers = ROOT_SERVERS[:]
        for step in range(20):
            if not current_servers:
                print("Серверов нет")
                return None
            server = current_servers.pop()
            answer = DNSProtocol.send_query(server, name)
            if not answer:
                current_servers.pop()
                continue
            if answer.flags.reply_code != 0:
                print(f"Ошибка DNS rcode = {answer.flags.reply_code}")
                return answer
            if answer.answers:
                print("Ответ найден")
                return answer
            if answer.authority_nameservers:
                ns_names = []
                for ns in answer.authority_nameservers:
                    ns_names.append(Utils.encode_domain(ns.data, ns.data_pointer)[0])
                print(f"NS Записи: {ns_names}")
                new_servers = []
                for add_record in answer.additional_records:
                    if add_record.name in ns_names:
                        new_servers.append(Utils.encode_ip(add_record.data, add_record.data_pointer))
                # if not new_servers:
                #     for ns in ns_names:
                #         print(f"разрешаем NS: {ns}")
                #         new_servers.append(DNSProtocol.resolve(ns))
                if new_servers:
                    current_servers = new_servers
                    continue
        print("Ничего")
        return None



    @staticmethod
    def send_query(dst, name):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(10000)
            try:
                query = DNSQuery(34679,
                                 DNSFlags(
                                     False,
                                     0,
                                     False,
                                     False,
                                     False,
                                     False,
                                     0),
                                 [DNSQuestion(name, 1, 1)],
                                 [],
                                 [],
                                 [])
                sock.sendto(query.encode(), (dst, 53))
                data, _ = sock.recvfrom(4096)
                return DNSQuery.decode(data)[0]
            except socket.timeout:
                print("timeout")
                return None
            finally:
                sock.close()
        except Exception as e:
            print("send error: ", e)
            raise e

    async def handle_dns_query(self, data, addr):
        try:
            query = DNSQuery.decode(data)[0]
            name = query.questions[0].name
            ok = True
            answer = None
            if name in self.cache:
                if self.cache[name][1] <= time.time():
                    self.cache.pop(name)
            else:
                answer = self.resolve(name)
                if answer and answer.flags.reply_code == 0:
                    ip = Utils.encode_ip(answer.answers[0].data, answer.answers[0].data_pointer)
                    self.cache[name] = (ip, time.time() + answer.answers[0].ttl)
                else:
                    ok = False
            result = None
            if ok:
                result = DNSQuery(query.id,
                                  DNSFlags(
                                      True,
                                      0,
                                      False,
                                      False,
                                      True,
                                      True,
                                      0),
                                  [],
                                  [DNSAnswer(
                                      name,
                                      1,
                                      1,
                                      max(0, int(self.cache[name][1] - time.time())),
                                      0,
                                      4,
                                      Utils.decode_ip(self.cache[name][0]))],
                                  [],
                                  [])
            else:
                result = DNSQuery(query.id,
                                  DNSFlags(
                                      True,
                                      0,
                                      False,
                                      False,
                                      True,
                                      True,
                                      answer.flags.reply_code),
                                  query.questions,
                                  [],
                                  [],
                                  [])
            self.transport.sendto(result.encode(), addr)

        except Exception as e:
            print(f"Ошибка обработки запроса: {e}")


async def main():
    loop = asyncio.get_running_loop()
    loop.set_debug(True)
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: DNSProtocol(),
        local_addr=('127.0.0.1', 5369)
    )

    try:
        await asyncio.Future()
    finally:
        transport.close()


if __name__ == '__main__':
    asyncio.run(main(), debug=True)