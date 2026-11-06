import struct
from my.Hw2Seti.Utils import Utils


class DNSFlags:
    def __init__(self,
                 response: bool,
                 opcode: int,
                 authoritative: bool,
                 truncated: bool,
                 recursion_desired: bool,
                 recursion_available: bool,
                 reply_code: int):
        self.response = response
        self.opcode = opcode
        self.authoritative = authoritative
        self.truncated = truncated
        self.recursion_desired = recursion_desired
        self.recursion_available = recursion_available
        self.reply_code = reply_code
        if opcode.bit_length() > 4:
            raise ValueError("to many bits for opcode")
        if reply_code.bit_length() > 4:
            raise ValueError("to many bits for reply code")

    def encode(self) -> bytes:
        bin_str = (f"{int(self.response)}"
                  f"{self.opcode:0{4}b}"
                  f"{int(self.authoritative)}"
                  f"{int(self.truncated)}"
                  f"{int(self.recursion_desired)}"
                  f"{int(self.recursion_available)}"
                  f"000"
                  f"{self.reply_code:0{4}b}")
        return int(bin_str, 2).to_bytes(2)

    @staticmethod
    def decode(data, pointer=0):
        bin_str = ''.join(f'{byte:08b}' for byte in data[pointer:pointer + 2])
        return DNSFlags(
            bin_str[0] == '1',
            int(bin_str[1:5]),
            bin_str[5] == '1',
            bin_str[6] == '1',
            bin_str[7] == '1',
            bin_str[8] == '1',
            int(bin_str[12:16], 2)
        ), pointer + 2

class DNSQuestion:
    def __init__(self, name: str, q_type: int, q_class: int):
        self.name = name
        self.q_type = q_type
        self.q_class = q_class

    def encode(self) -> bytes:
        return Utils.decode_domain(self.name) + struct.pack("!HH", self.q_type, self.q_class)

    @staticmethod
    def decode(data, pointer = 0):
        name, pointer = Utils.encode_domain(data, pointer)
        q_type, q_class = struct.unpack("!HH", data[pointer:pointer + 4])
        return DNSQuestion(name, q_type, q_class), pointer + 4

class DNSAnswer:
    def __init__(self, name: str, q_type: int, q_class: int, ttl: int, data_pointer: int,
                 data_length: int, data: bytes):
        self.name = name
        self.q_type = q_type
        self.q_class = q_class
        self.ttl = ttl
        self.data = data
        self.data_pointer = data_pointer
        self.data_length = data_length

    def encode(self) -> bytes:
        return (Utils.decode_domain(self.name)
                + struct.pack("!HHIH", self.q_type, self.q_class, self.ttl, len(self.data))
                + self.data[self.data_pointer:self.data_pointer + self.data_length])

    @staticmethod
    def decode(data, pointer = 0):
        name, pointer = Utils.encode_domain(data, pointer)
        q_type, q_class, ttl, data_length = struct.unpack("!HHIH", data[pointer:pointer + 10])
        pointer += 10
        return DNSAnswer(name, q_type, q_class, ttl, pointer, data_length, data), pointer + data_length

class DNSQuery:
    def __init__(self,
                 id: int,
                 flags: DNSFlags,
                 questions: list[DNSQuestion],
                 answers: list[DNSAnswer],
                 authority_nameservers: list[DNSAnswer],
                 additional_records: list[DNSAnswer],
                 ):
        self.id = id
        self.flags = flags
        self.questions = questions
        self.answers = answers
        self.authority_nameservers = authority_nameservers
        self.additional_records = additional_records

    def encode(self) -> bytes:
        result = (struct.pack("!H", self.id)
                + self.flags.encode()
                + struct.pack("!HHHH", len(self.questions),
                             len(self.answers), len(self.authority_nameservers), len(self.additional_records)))
        for question in self.questions:
            result += question.encode()
        for answer in self.answers:
            result += answer.encode()
        for answer in self.authority_nameservers:
            result += answer.encode()
        for answer in self.additional_records:
            result += answer.encode()
        return result

    @staticmethod
    def decode(data, pointer = 0):
        id: int = struct.unpack("!H", data[pointer:pointer + 2])[0]
        pointer += 2
        flags, pointer = DNSFlags.decode(data, pointer)
        (question_count,
         answer_count,
         authority_count,
         additional_count) = struct.unpack("!HHHH", data[pointer:pointer + 8])
        pointer += 8
        questions: list[DNSQuestion] = []
        for i in range(question_count):
            question, pointer = DNSQuestion.decode(data, pointer)
            questions.append(question)
        answers: list[DNSAnswer] = []
        for i in range(answer_count):
            answer, pointer = DNSAnswer.decode(data, pointer)
            answers.append(answer)
        authority_nameservers: list[DNSAnswer] = []
        for i in range(authority_count):
            answer, pointer = DNSAnswer.decode(data, pointer)
            authority_nameservers.append(answer)
        additional_records: list[DNSAnswer] = []
        for i in range(additional_count):
            answer, pointer = DNSAnswer.decode(data, pointer)
            additional_records.append(answer)
        return DNSQuery(id, flags, questions, answers, authority_nameservers, additional_records), pointer


