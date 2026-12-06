"""The learning path: every unit, in order."""

from . import unit1, unit2, unit3, unit4, unit5, unit6, unit7

UNITS = [unit1.UNIT, unit2.UNIT, unit3.UNIT, unit4.UNIT, unit5.UNIT, unit6.UNIT, unit7.UNIT]
STEPS = [step for unit in UNITS for step in unit.steps]
BY_ID = {step.id.upper(): step for step in STEPS}
UNIT_OF = {step.id: unit for unit in UNITS for step in unit.steps}


def get(step_id: str):
    return BY_ID[step_id.strip().upper()]


def next_step(step):
    index = STEPS.index(step)
    return STEPS[index + 1] if index + 1 < len(STEPS) else None
