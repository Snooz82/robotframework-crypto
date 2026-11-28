# Copyright 2018-  René Rohner
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from questionary import Style, prompt
from questionary import print as qprint

from CryptoLibrary.utils import CryptoUtility
from CryptoLibrary.version import __version__  # noqa: F401 (public)

custom_style_fancy = Style(
    [
        ('qmark', '#fac731 bold'),
        ('question', 'bold'),
        ('answer', '#06c8ff bold italic'),
        ('pointer', '#673ab7 bold'),
        ('highlighted', '#34AC5E bold'),
        ('selected', '#0abf5b'),
        ('separator', '#cc5454'),
        ('instruction', ''),
        ('text', ''),
        ('disabled', '#858585 italic'),
    ]
)


def _ask(questions):
    answer = prompt(questions, style=custom_style_fancy)
    if not answer:
        # questionary returns an empty answer when the user presses Ctrl+C.
        raise KeyboardInterrupt
    return answer


class Encrypter:
    def main(self):
        try:
            self.main_menu()
        except KeyboardInterrupt:
            qprint('Bye Bye...')

    def main_menu(self):
        questions = [
            {
                'type': 'list',
                'name': 'questions',
                'message': 'What do you want to do?',
                'choices': ['Encrypt', 'Open config', 'Quit'],
                'filter': lambda val: val.lower(),
            }
        ]
        answer = _ask(questions)
        while answer['questions'] != 'quit':
            if answer['questions'] == 'encrypt':
                self.encrypt()
            elif answer['questions'] == 'open config':
                self.configure_public_key()
            answer = _ask(questions)
        qprint('Bye Bye...')

    def encrypt(self):  # 1
        questions = [
            {
                'type': 'password',
                'message': 'Enter the password to encrypt',
                'name': 'password',
            }
        ]
        crypto = CryptoUtility()
        if not crypto.import_public_key_from_file():
            qprint('No public Key found!')
        else:
            answer = _ask(questions)
            qprint('Encrypted password: (use incl. "crypt:")\n')
            cipher_text = crypto.encrypt_text(answer['password'])
            qprint(f'{cipher_text}\n', style='bold blink #06c8ff')

    def configure_public_key(self):  # 3.2
        questions = [
            {
                'type': 'list',
                'name': 'questions',
                'message': 'What do you want to do?',
                'choices': [
                    'Set public key from string',
                    'Get public key from string',
                    'Delete public key',
                    'Back',
                ],
                'filter': lambda val: val.lower(),
            }
        ]
        answer = _ask(questions)
        if answer['questions'] == 'Get public key from string'.lower():
            self.get_public_key()
        elif answer['questions'] == 'Set public key from string'.lower():
            self.set_public_key_from_string()
        elif answer['questions'] == 'Delete public key'.lower():
            self.delete_public_key()

    def get_public_key(self):  # 3.2.1
        self._show_public_key()

    def set_public_key_from_string(self):  # 3.2.2
        questions = [
            {
                'type': 'input',
                'name': 'public_key',
                'message': 'Input public_key as Base64:',
            }
        ]
        crypto = CryptoUtility()
        answer = _ask(questions)
        if answer['public_key'] != '':
            try:
                crypto.set_public_key(answer['public_key'])
                qprint(crypto.export_public_key_to_file())
                qprint('Key successfully stored!\n')
            except Exception as e:
                qprint(str(e))

    def delete_public_key(self):
        delete_password = [
            {
                'type': 'list',
                'name': 'delete_public',
                'message': 'Do you really want to delete public key?',
                'choices': ['Yes', 'No'],
                'filter': lambda val: val.lower(),
            }
        ]
        answer = _ask(delete_password)
        if answer['delete_public'] == 'yes':
            crypto = CryptoUtility()
            if crypto.delete_public_key_file():
                qprint('Successfully deleted!')

    def _show_public_key(self):
        crypto = CryptoUtility()
        key = crypto.import_public_key_from_file()
        if key:
            qprint(f'Public Key: {key}\n')


if __name__ == '__main__':
    Encrypter().main()
