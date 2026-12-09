import json
import msvcrt
import tinytuya

# 1. Cargar datos actualizados de los archivos JSON
with open('tinytuya.json', 'r', encoding='utf-8') as f:
    device_id = json.load(f)['apiDeviceID']

with open('devices.json', 'r', encoding='utf-8') as f:
    info_dev = next(d for d in json.load(f) if d['id'] == device_id)
    local_key = info_dev['key']
    nombre = info_dev['name'].strip()

with open('snapshot.json', 'r', encoding='utf-8') as f:
    info_red = next(d for d in json.load(f)['devices'] if d['id'] == device_id)
    ip_local = info_red['ip']
    version = float(info_red['ver'])

# 2. Conexión persistente ultrarrápida
lampara = tinytuya.BulbDevice(
    dev_id=device_id,
    address=ip_local,
    local_key=local_key,
    version=version
)
lampara.set_socketPersistent(True)
lampara.set_socketTimeout(1.5)

# Función para cambiar colores al instante usando el DP 24 (HSV en hexadecimal)
def poner_color(h, s=1000, v=1000):
    hex_color = f"{h:04x}{s:04x}{v:04x}"
    lampara.set_multiple_values({'20': True, '21': 'colour', '24': hex_color}, nowait=True)

print(f"Conectado a: {nombre} ({ip_local} | v{version})")
print("""
=== CONTROL INSTANTÁNEO (Presiona una tecla) ===
[1] Encender        [2] Apagar
[R] Rojo            [G] Verde           [B] Azul
[M] Violeta         [C] Celeste         [W] Blanco normal
[+] Brillo 100%     [-] Brillo 20%      [Q] Salir
""")

while True:
    if msvcrt.kbhit():
        tecla = msvcrt.getch().decode('utf-8', errors='ignore').lower()

        if tecla == '1':
            print("-> Encender")
            lampara.set_value(20, True, nowait=True)
        elif tecla == '2':
            print("-> Apagar")
            lampara.set_value(20, False, nowait=True)
        elif tecla == 'r':
            print("-> Rojo")
            poner_color(0)
        elif tecla == 'g':
            print("-> Verde")
            poner_color(120)
        elif tecla == 'b':
            print("-> Azul")
            poner_color(240)
        elif tecla == 'm':
            print("-> Violeta")
            poner_color(285)
        elif tecla == 'c':
            print("-> Celeste")
            poner_color(180)
        elif tecla == 'w':
            print("-> Blanco")
            lampara.set_multiple_values({'20': True, '21': 'white', '22': 1000, '23': 500}, nowait=True)
        elif tecla == '+':
            print("-> Brillo 100%")
            lampara.set_value(22, 1000, nowait=True)
        elif tecla == '-':
            print("-> Brillo 20%")
            lampara.set_value(22, 200, nowait=True)
        elif tecla == 'q':
            break

lampara.close()
print("Desconectado.")
