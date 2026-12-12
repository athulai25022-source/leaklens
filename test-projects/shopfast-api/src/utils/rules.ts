export function buildDiscountRule(expression: string) {
  return new Function('cart', `return ${expression};`);
}

export function scheduleReminder(userName: string) {
  setTimeout('notify("' + userName + '")', 5000);
}
