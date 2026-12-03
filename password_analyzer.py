def has_number(password):
	return any(character.isdigit() for character in password)
