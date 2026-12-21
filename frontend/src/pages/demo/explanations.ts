import type { Board, Candidate, Part } from "./model";

type Guide = { overview: string; roles: Record<string, string> };

const guides: Record<string, Guide> = {
  "Motor Controller": {
    overview: "This board controls a motor. The microcontroller sends timed pulses to two driver chips. They switch power from J1 to the motor at J2. Changing how long each pulse stays on adjusts the power delivered to the motor.",
    roles: {
      J1: "Power enters the board here. J1 connects the external supply and provides the ground return.",
      U1: "The microcontroller runs the motor control program. It sends pulses to U2 and U3 to control how much power reaches the motor.",
      U2: "This driver takes the PWM_A control pulses from U1 and switches power to the motor through OUT_A on J2.",
      U3: "This driver takes the PWM_B control pulses from U1 and switches power to the motor through OUT_B on J2.",
      J2: "The motor plugs in here. J2 carries the two driver outputs and the sensing lines that run back to U1.",
      C1: "This capacitor stores charge near the power input. It helps steady the supply voltage when the motor drivers switch.",
      C2: "This capacitor helps smooth brief changes in the power supply as the motor draws current.",
      R1: "This resistor helps set the voltage on U1’s enable line. That signal determines whether the controller is active.",
      R2: "This resistor helps keep the reset signal at a defined voltage so electrical noise is less likely to restart U1.",
      Y1: "The crystal provides a steady timing reference for U1. The controller uses that timing to generate consistent motor drive pulses.",
      D1: "This LED lights when U1 drives the STAT_A line. It gives a visible indication of the first status signal.",
      D2: "This LED shows the state of U1’s STAT_B output. The controller program determines what its light pattern means.",
    },
  },
  "Air Sensor": {
    overview: "This board collects air measurements. The microcontroller reads the sensor over two wires, one for timing and one for data. USB supplies power and provides a way to send readings to a computer.",
    roles: {
      J1: "The USB connector supplies power and carries data between the computer and U1 on the D+ and D− lines.",
      U1: "The microcontroller requests readings from S1, processes them and can send the results to a computer over USB.",
      S1: "This sensor turns a property of the surrounding air into a digital reading. The sample leaves the specific measurement unspecified.",
      R1: "R1 limits current in the supply path near D1. The sample omits its resistance, so the exact current is unknown.",
      D1: "This LED gives a visible indication that power is present on the supply line.",
      C1: "This capacitor helps smooth brief voltage changes near the USB power input.",
      C2: "This capacitor helps keep the supply near the sensor steady, reducing noise that could affect readings.",
    },
  },
  "Power Module": {
    overview: "This board converts input power at J1 into a regulated output at J2. U1 switches current through the inductor. R1 feeds information about the output voltage back to U1 so it can adjust the switching as the load changes.",
    roles: {
      J1: "J1 carries input voltage and ground to the regulator circuit.",
      U1: "The regulator switches current through L1. It uses feedback from R1 to adjust the switching and keep the output voltage steady.",
      L1: "The inductor stores energy in a magnetic field and releases it between switching pulses. That smooths the current delivered to J2.",
      J2: "This connector delivers regulated power to the device being supplied. The feedback line also samples the voltage here.",
      C1: "This input capacitor supplies short bursts of current when U1 switches on, helping limit dips in the incoming voltage.",
      C2: "This capacitor helps filter rapid voltage changes. The sample shows its ground connection but leaves the other terminal unspecified.",
      R1: "This feedback resistor helps U1 sense the voltage at J2. U1 uses that signal to correct changes in the output voltage.",
    },
  },
};

const functions = new Map(Object.entries({
  resistor: "A resistor limits current or helps set a voltage in a circuit.",
  capacitor: "A capacitor stores charge and can smooth short voltage changes.",
  inductor: "An inductor stores energy in a magnetic field and resists sudden changes in current.",
  mcu: "A microcontroller runs a program that reads inputs and controls outputs.",
  led: "An LED emits light when current flows through it in the forward direction.",
  driver: "A driver converts a control signal into the current or voltage a load needs.",
  regulator: "A regulator keeps a supply voltage steady as conditions change.",
  sensor: "A sensor converts a physical measurement into an electrical signal.",
  crystal: "A crystal provides a stable timing reference for electronic circuits.",
  diode: "A diode conducts current primarily in one direction.",
  connector: "A connector carries power or signals between the board and an external device.",
  usb: "A USB connection can carry power and data between devices.",
  transistor: "A transistor can switch or amplify an electrical signal.",
}));

export function explain(board: Board, layout: Candidate, sample: boolean, part?: Part) {
  const guide = sample ? guides[board.name] : undefined;
  if (part) {
    return guide?.roles[part.id] ?? functions.get(part.type.toLowerCase()) ??
      `The design identifies ${part.id} as “${part.type}”. Its specific function is unknown from the supplied layout. A schematic or part number would help identify it.`;
  }
  if (guide) return guide.overview;
  const nets = new Set(layout.traces.map(trace => trace.net));
  return `A printed circuit board (PCB) holds components in place and uses copper paths to carry power and signals between them. ${board.name} shows ${layout.components.length} components and ${nets.size} named electrical networks. Select a part to learn what its type typically does.`;
}
