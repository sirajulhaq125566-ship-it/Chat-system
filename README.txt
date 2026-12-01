pip install -r requirements.txt
uvicorn main:app --reload

API docs: http://localhost:8000/docs
POST /register   {username, password}
POST /login      {username, password}
GET  /users      (Header: Authorization: <token>)
GET  /history/{user}  (Header: Authorization: <token>)
WS   /ws/{token}  send: {"to":"ali","body":"سلام"}
