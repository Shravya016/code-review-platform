function total(items) {
  var sum = 0;
  for (var i = 0; i < items.length; i++) {
    var value = items[i];
    sum += value;
  }
  return sum;
}
