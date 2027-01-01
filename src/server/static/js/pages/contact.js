document.querySelectorAll('form.page-contact').forEach(function (form) {
  const conditionalFields = Array.from(form.querySelectorAll('[data-required-when-field]'));
  const limitedFields = Array.from(form.querySelectorAll('[data-max-length-when-prefix]'));

  function updateRequired(field) {
    const controller = form.elements.namedItem(field.dataset.requiredWhenField);
    field.required = Boolean(controller && controller.value === field.dataset.requiredWhenEquals);
  }

  function updateMaxLength(field, defaultLimit) {
    const prefix = field.dataset.maxLengthWhenPrefix;
    const conditionalLimit = Number(field.dataset.maxLengthWhenLimit);
    field.maxLength = prefix && field.value.startsWith(prefix) ? conditionalLimit : defaultLimit;
  }

  conditionalFields.forEach(function (field) {
    const controller = form.elements.namedItem(field.dataset.requiredWhenField);
    updateRequired(field);
    if (controller) controller.addEventListener('change', function () { updateRequired(field); });
  });
  limitedFields.forEach(function (field) {
    const defaultLimit = field.maxLength;
    updateMaxLength(field, defaultLimit);
    field.addEventListener('input', function () { updateMaxLength(field, defaultLimit); });
  });
});
