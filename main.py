# uvicorn main:app --reload
from defs import *
from fastapi import FastAPI, Depends, APIRouter, HTTPException, Request

router = APIRouter(
    prefix="/data",
    dependencies=[Depends(check)]
)

app = FastAPI()
app.include_router(router)

@router.post("")
def posts(request: Request):
    return {"msg": "HELO"}
